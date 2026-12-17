# ---
# title: quality-gates-package
# description: 공통 무의존성 품질 게이트 패키지 PEP 562 지연 로딩(Lazy __getattr__) 공개 파사드
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 quality_gates/__init__.py가 모든 하위 모듈을 즉시 임포트(eager import)해 arch-fitness.py 실행 시
#   mutation과 fault_harness까지 불필요하게 적재했다. PEP 562 지연 __getattr__ 파사드로 시작 결합을 제거한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts(Ch.3/7 모듈 경계), 클린 소프트웨어(ADP · SDP · CRP), GoF 디자인 패턴(Facade).
#   참고 표준: PEP 562 Module __getattr__ and __dir__ (https://peps.python.org/pep-0562/).
# [동작] 입력: `from quality_gates import <symbol>` 또는 하위 모듈 직접 임포트 →
#   처리: 하위 모듈 직접 임포트 시 타 하위 모듈을 일절 적재하지 않고, 패키지 최상위 심볼 접근 시에만 해당 모듈을 지연 적재·캐시 →
#   출력: 요청된 공개 심볼 또는 AttributeError
# [확인] tests/test_quality_gates_fitness.py(지연 로딩 격리 검증), `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 패키지 최상위 공개 심볼 목록은 `_MODULE_EXPORTS` · `_SYMBOL_TO_MODULE` 매핑과 `__all__`로 동기화 관리한다.

from __future__ import annotations

import importlib
from typing import Any

_MODULE_EXPORTS: dict[str, tuple[str, ...]] = {
    "quality_gates.fault_harness": (
        "AdversarialPathFixture",
        "inject_adversarial_paths",
        "inject_broken_pipe",
        "inject_fs_fault",
        "inject_subprocess_chaos",
        "send_socket_short_read",
    ),
    "quality_gates.fitness": (
        "FitnessReport",
        "FitnessThresholds",
        "FitnessViolation",
        "ImportLayer",
        "ModuleCoupling",
        "apply_ratchet_baseline",
        "compute_mccabe_complexity",
        "compute_real_nesting_depth",
        "count_function_parameters",
        "discover_python_files",
        "evaluate_architecture_fitness",
        "find_tarjan_cycles",
        "fitness_report_to_dict",
        "load_ratchet_baseline",
        "parse_target_python_version",
        "render_fitness_report_text",
        "save_ratchet_baseline",
    ),
    "quality_gates.mutation": (
        "DEFAULT_MUTATION_OPERATORS",
        "BooleanOpMutator",
        "BoundaryConstantMutator",
        "BranchInvertMutator",
        "ComparisonOpMutator",
        "MetaPathImportSandbox",
        "MutantCandidate",
        "MutantOutcome",
        "MutantStatus",
        "MutationOperator",
        "MutationReport",
        "MutationRunConfig",
        "MutationSandbox",
        "ReturnValueMutator",
        "ShadowCopySandbox",
        "UnaryNotMutator",
        "assemble_mutation_report",
        "collect_covered_lines",
        "collect_git_changed_lines",
        "extract_optimize_level",
        "generate_mutants_for_source",
        "is_bytecode_equivalent",
        "is_main_guard_if",
        "is_type_checking_if",
        "mutation_report_to_dict",
        "render_mutation_report_text",
        "run_mutation_audit",
    ),
    "quality_gates.shared": (
        "DEFAULT_COMMAND_TIMEOUT_SECONDS",
        "DEFAULT_MAX_OUTPUT_BYTES",
        "QUALITY_GATES_VERSION",
        "SCHEMA_VERSION",
        "CancellationToken",
        "GateConfig",
        "ProcessExecutionResult",
        "SanitizingArgumentParser",
        "apply_ansi_style",
        "argv_requests_help",
        "atomic_write_text",
        "escape_c1_controls_for_json",
        "extract_color_preference_from_argv",
        "is_process_group_alive",
        "is_quarantined_bak_path",
        "load_gate_config",
        "resolve_confined_path",
        "resolve_target_python",
        "run_cli_with_cancel_guards",
        "run_cli_with_signal_guards",
        "run_isolated_command",
        "sanitize_terminal_text",
        "sanitize_utf8_surrogates",
        "should_colorize_stream",
        "terminate_subprocess_group",
    ),
}

_SYMBOL_TO_MODULE: dict[str, str] = {
    symbol: module_name
    for module_name, symbols in _MODULE_EXPORTS.items()
    for symbol in symbols
}

__all__ = [
    "DEFAULT_COMMAND_TIMEOUT_SECONDS",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MUTATION_OPERATORS",
    "QUALITY_GATES_VERSION",
    "SCHEMA_VERSION",
    "AdversarialPathFixture",
    "BooleanOpMutator",
    "BoundaryConstantMutator",
    "BranchInvertMutator",
    "CancellationToken",
    "ComparisonOpMutator",
    "FitnessReport",
    "FitnessThresholds",
    "FitnessViolation",
    "GateConfig",
    "ImportLayer",
    "MetaPathImportSandbox",
    "ModuleCoupling",
    "MutantCandidate",
    "MutantOutcome",
    "MutantStatus",
    "MutationOperator",
    "MutationReport",
    "MutationRunConfig",
    "MutationSandbox",
    "ProcessExecutionResult",
    "ReturnValueMutator",
    "SanitizingArgumentParser",
    "ShadowCopySandbox",
    "UnaryNotMutator",
    "apply_ansi_style",
    "apply_ratchet_baseline",
    "argv_requests_help",
    "assemble_mutation_report",
    "atomic_write_text",
    "collect_covered_lines",
    "collect_git_changed_lines",
    "compute_mccabe_complexity",
    "compute_real_nesting_depth",
    "count_function_parameters",
    "discover_python_files",
    "escape_c1_controls_for_json",
    "evaluate_architecture_fitness",
    "extract_color_preference_from_argv",
    "extract_optimize_level",
    "find_tarjan_cycles",
    "fitness_report_to_dict",
    "generate_mutants_for_source",
    "inject_adversarial_paths",
    "inject_broken_pipe",
    "inject_fs_fault",
    "inject_subprocess_chaos",
    "is_bytecode_equivalent",
    "is_main_guard_if",
    "is_process_group_alive",
    "is_quarantined_bak_path",
    "is_type_checking_if",
    "load_gate_config",
    "load_ratchet_baseline",
    "mutation_report_to_dict",
    "parse_target_python_version",
    "render_fitness_report_text",
    "render_mutation_report_text",
    "resolve_confined_path",
    "resolve_target_python",
    "run_cli_with_cancel_guards",
    "run_cli_with_signal_guards",
    "run_isolated_command",
    "run_mutation_audit",
    "sanitize_terminal_text",
    "sanitize_utf8_surrogates",
    "save_ratchet_baseline",
    "send_socket_short_read",
    "should_colorize_stream",
    "terminate_subprocess_group",
]


def __getattr__(name: str) -> Any:
    module_name = _SYMBOL_TO_MODULE.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(module_name)
    value = getattr(module, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return list(__all__)
