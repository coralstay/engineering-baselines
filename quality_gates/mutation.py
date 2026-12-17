# ---
# title: quality-gates-mutation
# description: 순수 Python 3.9+ stdlib AST Mutation Testing 엔진 하위 7모듈 통합 파사드
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 1,119줄 단일 God 모듈(임포트 15/15 상한)을 Ports & Adapters 및 Split Phase 경계에 따라
#   7개 응집 서브모듈(mutation_models, mutation_operators, mutation_sandboxes, mutation_git,
#   mutation_coverage, mutation_runner, mutation_render)로 분해하되 기존 공개 API 계약을 100% 보존한다.
#   참고 도서: 만들면서 배우는 클린아키텍처(Ports & Adapters), 소프트웨어 아키텍처 The Hard Parts(Ch.7),
#   리팩터링 2판(Split Phase · Extract Module · Facade), 클린 소프트웨어(SRP · LSP · DIP).
#   참고 논문·표준: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf), ISO/IEC 25010:2023 Maintainability.
# [동작] 입력: `from quality_gates.mutation import ...` 임포트 요청 →
#   처리: 하위 7개 응집 모듈의 공개 값 객체·포트·어댑터·엔진·렌더러 심볼 재노출 →
#   출력: 하위 호환 `__all__` 공개 네임스페이스
# [확인] tests/test_quality_gates_mutation.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 파사드 모듈 자체는 비즈니스 로직을 포함하지 않으며 모든 구현은 하위 7개 모듈에 위치한다.

from __future__ import annotations

from quality_gates.mutation_coverage import (
    collect_covered_lines,
    extract_optimize_level,
)
from quality_gates.mutation_git import collect_git_changed_lines
from quality_gates.mutation_models import (
    MutantCandidate,
    MutantOutcome,
    MutantStatus,
    MutationOperator,
    MutationReport,
    MutationRunConfig,
    MutationSandbox,
    assemble_mutation_report,
    candidate_intersects_lines,
)
from quality_gates.mutation_operators import (
    DEFAULT_MUTATION_OPERATORS,
    BooleanOpMutator,
    BoundaryConstantMutator,
    BranchInvertMutator,
    ComparisonOpMutator,
    ReturnValueMutator,
    UnaryNotMutator,
    generate_mutants_for_source,
    is_bytecode_equivalent,
    is_main_guard_if,
    is_type_checking_if,
)
from quality_gates.mutation_render import (
    mutation_report_to_dict,
    render_mutation_report_text,
)
from quality_gates.mutation_runner import run_mutation_audit
from quality_gates.mutation_sandboxes import MetaPathImportSandbox, ShadowCopySandbox

_assemble_mutation_report = assemble_mutation_report

__all__ = [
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
    "candidate_intersects_lines",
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
]
