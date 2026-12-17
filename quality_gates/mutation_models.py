# ---
# title: quality-gates-mutation-models
# description: AST Mutation Testing 도메인 값 객체 · 포트(MutationOperator · MutationSandbox) · Papadakis 점수 집계 모듈
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 1,119줄 단일 mutation.py에서 도메인 값 객체·포트·점수 산식을 분리하고,
#   UNCOVERED_SKIP을 분모에서 제외해 0% 테스트 코드와 서브프로세스 CLI를 100.0% PASS로 오판하던 치명 결함을 교정한다.
#   참고 도서: 만들면서 배우는 클린아키텍처(Ports & Adapters), 리팩터링 2판(Extract Module), 클린 소프트웨어(SRP · DIP).
#   참고 논문·표준: Papadakis et al. 2019 "Mutation Testing Advances" (https://arxiv.org/pdf/1808.05969.pdf),
#   Jia & Harman 2011 IEEE TSE, PEP 544, PEP 626, ISO/IEC 25010:2023 Maintainability (Testability).
# [동작] 입력: 변이 후보·실행 결과·동치 개수·최소 합격 점수 →
#   처리: effective_total = killed + timed_out + survived + uncovered(Papadakis 공식)로 점수 및 verdict(PASS/FAIL) 산출 →
#   출력: MutantCandidate, MutantOutcome, MutationRunConfig, MutationReport 불변 값 객체 및 포트 프로토콜
# [확인] tests/test_quality_gates_mutation.py(0%-커버리지 0.0% FAIL, 서브프로세스 CLI 0.0% FAIL, 전원 ERROR 0.0% FAIL),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 동치 변이(EQUIVALENT)만 분모에서 제외하며 미커버 변이(UNCOVERED_SKIP)는 생존과 동등하게 분모에 산입한다.

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from quality_gates.shared import (
    QUALITY_GATES_VERSION,
    SCHEMA_VERSION,
    CancellationToken,
)


class MutantStatus(str, Enum):
    """Classification of a generated first-order mutant."""

    KILLED = "KILLED"
    SURVIVED = "SURVIVED"
    TIMEOUT = "TIMEOUT"
    EQUIVALENT = "EQUIVALENT"
    UNCOVERED_SKIP = "UNCOVERED_SKIP"
    ERROR = "ERROR"


@dataclass(frozen=True)
class MutantCandidate:
    """Immutable specification of a single first-order AST mutant."""

    mutant_id: str
    file_path: str
    line_number: int
    column_offset: int
    operator_name: str
    description: str
    mutated_source: str
    unified_diff_line: str
    end_line_number: int | None = None


def candidate_intersects_lines(
    candidate: MutantCandidate,
    line_numbers: frozenset[int],
) -> bool:
    """Return True when any executable line in candidate's AST span is present in line_numbers."""
    end_line = (
        candidate.line_number
        if candidate.end_line_number is None
        else max(candidate.line_number, candidate.end_line_number)
    )
    return any(line in line_numbers for line in range(candidate.line_number, end_line + 1))


@dataclass(frozen=True)
class MutantOutcome:
    """Result of evaluating one MutantCandidate against the test suite."""

    candidate: MutantCandidate
    status: str
    duration_seconds: float
    detail: str = ""


@dataclass(frozen=True)
class MutationRunConfig:
    """Parameter object configuring an end-to-end mutation testing run."""

    repo_root: Path
    target_files: tuple[Path, ...]
    test_command: tuple[str, ...] = ("-B", "-m", "unittest", "discover", "-s", "tests", "-f")
    python_executable: str = "auto"
    coverage_guided: bool = True
    sandbox_mode: str = "shadow"
    max_workers: int = 1
    max_mutants: int | None = None
    allowed_lines_by_file: Mapping[Path, frozenset[int]] | None = None
    min_score_percent: float = 0.0
    timeout_seconds: float | None = None
    exclude_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class MutationReport:
    """Aggregated Papadakis et al. (2019) mutation testing report."""

    schema_version: int
    tool: str
    version: str
    target_files: tuple[str, ...]
    baseline_duration_seconds: float
    total_candidates: int
    killed_count: int
    timeout_count: int
    survived_count: int
    equivalent_count: int
    uncovered_count: int
    error_count: int
    mutation_score_percent: float
    outcomes: tuple[MutantOutcome, ...]
    min_score_percent: float = 0.0
    verdict: str = "PASS"


class MutationOperator(Protocol):
    """Strategy interface for generating first-order AST mutation descriptors."""

    name: str

    def plan_mutations(self, node: ast.AST) -> list[tuple[str, dict[str, Any]]]: ...

    def apply_mutation(self, node: ast.AST, payload: Mapping[str, Any]) -> ast.AST: ...


class MutationSandbox(Protocol):
    """Driven port isolating mutant execution without modifying the repository on disk."""

    def execute_mutant(
        self,
        candidate: MutantCandidate,
        python_executable: str,
        test_command: Sequence[str],
        timeout_seconds: float,
        *,
        cancel_event: CancellationToken | None = None,
    ) -> MutantOutcome: ...


def _count_status(outcomes: Sequence[MutantOutcome]) -> dict[str, int]:
    tally = {status.value: 0 for status in MutantStatus}
    for outcome in outcomes:
        if outcome.status in tally:
            tally[outcome.status] += 1
    return tally


def assemble_mutation_report(  # ---- 1
    target_files: Sequence[Path],
    baseline_duration: float,
    all_outcomes: Sequence[MutantOutcome],
    equivalent_total: int,
    *,
    min_score_percent: float = 0.0,
) -> MutationReport:
    """Compute sound Papadakis mutation score including UNCOVERED_SKIP in the denominator."""
    tally = _count_status(all_outcomes)
    killed = tally[MutantStatus.KILLED.value]
    timed_out = tally[MutantStatus.TIMEOUT.value]
    survived = tally[MutantStatus.SURVIVED.value]
    uncovered = tally[MutantStatus.UNCOVERED_SKIP.value]
    errored = tally[MutantStatus.ERROR.value]
    effective_total = killed + timed_out + survived + uncovered
    if effective_total == 0:
        score = 0.0 if errored > 0 else 100.0
    else:
        score = round(100.0 * (killed + timed_out) / effective_total, 2)
    verdict = "FAIL" if (errored > 0 or score < min_score_percent) else "PASS"
    return MutationReport(
        schema_version=SCHEMA_VERSION,
        tool="mut-audit",
        version=QUALITY_GATES_VERSION,
        target_files=tuple(str(file_path) for file_path in target_files),
        baseline_duration_seconds=round(baseline_duration, 3),
        total_candidates=len(all_outcomes) + equivalent_total,
        killed_count=killed,
        timeout_count=timed_out,
        survived_count=survived,
        equivalent_count=equivalent_total,
        uncovered_count=uncovered,
        error_count=errored,
        mutation_score_percent=score,
        outcomes=tuple(all_outcomes),
        min_score_percent=min_score_percent,
        verdict=verdict,
    )


# ======== 노트 ========
# 1 Sound Papadakis 변이 점수 분모
#   설명: 커버리지 가지치기(UNCOVERED_SKIP)는 실행 생략 최적화일 뿐이며 미테스트 변이는 생존과 동일하게 분모에 포함해 0%-커버리지 100% 위양성을 차단한다.
#   관련: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf), Jia & Harman 2011 IEEE TSE, tests/test_quality_gates_mutation.py
#   개념: Mutation Score 건전성 · 커버리지 가지치기
