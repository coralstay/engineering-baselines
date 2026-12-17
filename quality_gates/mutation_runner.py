# ---
# title: quality-gates-mutation-runner
# description: 5단계 Split Phase 변이 파이프라인 오케스트레이터(취소 가능 병렬 워커 · 샌드박스 기준선 검증)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 mutation.py의 ThreadPoolExecutor with 블록은 SIGTERM/SIGINT 시 cancel_futures나 취소 토큰 없이
#   모든 워커 종료까지 대기해 --workers > 1 실행이 타임아웃 동안 행(hang)에 빠졌고, 샌드박스 기준선 검증이 없어
#   누락된 픽스처가 100% KILLED로 위장되었다. 공유 취소 토큰과 샌드박스 기준선 확인을 갖춘 전담 러너로 분리한다.
#   참고 도서: 리팩터링 2판(Split Phase · Extract Module), 클린 소프트웨어(DRY · SRP),
#   만들면서 배우는 클린아키텍처(Application Service).
#   참고 논문·표준: Papadakis et al. 2019 (Mutant Sampling Unbiasedness · Coverage-Guided Pruning),
#   PEP 626, POSIX.1-2024 Signal Cancellation, ISO/IEC/IEEE 29119-4:2021, docs/cli-standards/02-agent-ergonomic-cli-spec.md (AE-07).
# [동작] 입력: MutationRunConfig 및 선택적 읽기 전용 CancellationToken →
#   처리: (1) 기준 테스트 실행, (2) 선택적 커버리지 추적, (3) 문장 단위 고속 변이 생성 및 가지치기,
#   (4) 샌드박스 기준선 무결성 검증 후 취소 가능 병렬/직렬 실행(cancel_futures=True), (5) Papadakis 리포트 조립 →
#   출력: MutationReport 불변 값 객체(원본 저장소 0바이트 무수정)
# [확인] tests/test_quality_gates_mutation.py, tests/test_concurrency_and_signals.py(mut-audit --workers 2 SIGTERM 즉시 종료),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 워커 취소 응답 지연은 run_isolated_command 폴링 주기(50ms)와 프로세스 그룹 회수 유예(50ms) 이내로 제한된다.

from __future__ import annotations

import os
import stat
import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from cli_runtime import CompositeCancellationToken, await_future_interruptibly
from quality_gates.mutation_coverage import (
    collect_covered_lines,
    extract_optimize_level,
    validate_metapath_test_command,
)
from quality_gates.mutation_models import (
    MutantCandidate,
    MutantOutcome,
    MutantStatus,
    MutationReport,
    MutationRunConfig,
    assemble_mutation_report,
    candidate_intersects_lines,
)
from quality_gates.mutation_operators import generate_mutants_for_source
from quality_gates.mutation_sandboxes import MetaPathImportSandbox, ShadowCopySandbox
from quality_gates.shared import (
    CancellationToken,
    is_quarantined_bak_path,
    resolve_confined_path,
    resolve_target_python,
    run_isolated_command,
)


@dataclass(frozen=True)
class _BatchExecutionContext:
    repo_root: Path
    sandbox_mode: str
    python_executable: str
    test_command: tuple[str, ...]
    timeout_seconds: float
    max_workers: int
    exclude_globs: tuple[str, ...]


def _verify_shadow_baseline(
    sandbox: ShadowCopySandbox,
    context: _BatchExecutionContext,
    cancel_event: CancellationToken,
) -> None:
    check = sandbox.verify_baseline(
        context.python_executable,
        context.test_command,
        context.timeout_seconds,
        cancel_event=cancel_event,
    )
    if check.cancelled:
        raise RuntimeError("Mutation audit cancelled during sandbox baseline verification")
    if check.exit_code != 0:
        detail = check.stderr[:300] or check.error or f"exit {check.exit_code}"
        raise RuntimeError(f"ShadowCopySandbox baseline failed (missing fixture or environment drift): {detail}")


def _verify_metapath_baseline(
    sandbox: MetaPathImportSandbox,
    candidates: Sequence[MutantCandidate],
    context: _BatchExecutionContext,
    cancel_event: CancellationToken,
) -> None:
    seen_targets = sorted({Path(item.file_path) for item in candidates})
    for target_rel in seen_targets:
        check = sandbox.verify_baseline(
            target_rel,
            context.python_executable,
            context.test_command,
            context.timeout_seconds,
            cancel_event=cancel_event,
        )
        if check.cancelled:
            raise RuntimeError("Mutation audit cancelled during MetaPath baseline verification")
        if check.exit_code != 0:
            detail = check.stderr[:300] or check.error or f"exit {check.exit_code}"
            raise RuntimeError(f"MetaPathImportSandbox baseline failed for {target_rel}: {detail}")


def _run_metapath_batch(
    sandbox: MetaPathImportSandbox,
    candidates: Sequence[MutantCandidate],
    context: _BatchExecutionContext,
    worker_count: int,
    internal_cancel: threading.Event,
    active_cancel: CancellationToken,
) -> list[MutantOutcome]:
    if worker_count == 1:
        return [
            sandbox.execute_mutant(
                item,
                context.python_executable,
                context.test_command,
                context.timeout_seconds,
                cancel_event=active_cancel,
            )
            for item in candidates
        ]

    def _run_item(item: MutantCandidate) -> MutantOutcome:
        if active_cancel.is_set():
            return MutantOutcome(item, MutantStatus.ERROR.value, 0.0, "Cancelled")
        return sandbox.execute_mutant(
            item,
            context.python_executable,
            context.test_command,
            context.timeout_seconds,
            cancel_event=active_cancel,
        )

    executor = ThreadPoolExecutor(max_workers=worker_count)
    try:
        futures = [executor.submit(_run_item, item) for item in candidates]
        outcomes = [await_future_interruptibly(future) for future in futures]
    except BaseException:
        internal_cancel.set()
        executor.shutdown(wait=True, cancel_futures=True)
        raise
    executor.shutdown(wait=True)
    return outcomes


def _run_shadow_bucket(
    bucket: Sequence[tuple[int, MutantCandidate]],
    context: _BatchExecutionContext,
    active_cancel: CancellationToken,
) -> list[tuple[int, MutantOutcome]]:
    results: list[tuple[int, MutantOutcome]] = []
    with ShadowCopySandbox(context.repo_root, exclude_globs=context.exclude_globs) as sandbox:
        for item_index, item in bucket:
            if active_cancel.is_set():
                results.append((item_index, MutantOutcome(item, MutantStatus.ERROR.value, 0.0, "Cancelled")))
                continue
            outcome = sandbox.execute_mutant(
                item,
                context.python_executable,
                context.test_command,
                context.timeout_seconds,
                cancel_event=active_cancel,
            )
            results.append((item_index, outcome))
    return results


def _run_shadow_batch(
    candidates: Sequence[MutantCandidate],
    context: _BatchExecutionContext,
    worker_count: int,
    internal_cancel: threading.Event,
    active_cancel: CancellationToken,
) -> list[MutantOutcome]:
    if worker_count == 1:
        with ShadowCopySandbox(context.repo_root, exclude_globs=context.exclude_globs) as sandbox:
            _verify_shadow_baseline(sandbox, context, active_cancel)
            return [
                sandbox.execute_mutant(
                    item,
                    context.python_executable,
                    context.test_command,
                    context.timeout_seconds,
                    cancel_event=active_cancel,
                )
                for item in candidates
            ]
    with ShadowCopySandbox(context.repo_root, exclude_globs=context.exclude_globs) as verify_sandbox:
        _verify_shadow_baseline(verify_sandbox, context, active_cancel)
    buckets: list[list[tuple[int, MutantCandidate]]] = [[] for _ in range(worker_count)]
    for index, candidate in enumerate(candidates):
        buckets[index % worker_count].append((index, candidate))
    indexed_results: dict[int, MutantOutcome] = {}
    executor = ThreadPoolExecutor(max_workers=worker_count)
    try:
        futures = [executor.submit(_run_shadow_bucket, bucket, context, active_cancel) for bucket in buckets]
        for future in futures:
            for item_index, outcome in await_future_interruptibly(future):
                indexed_results[item_index] = outcome
    except BaseException:
        internal_cancel.set()
        executor.shutdown(wait=True, cancel_futures=True)
        raise
    executor.shutdown(wait=True)
    return [indexed_results[index] for index in range(len(candidates))]


def _execute_candidate_batch(
    candidates: Sequence[MutantCandidate],
    context: _BatchExecutionContext,
    internal_cancel: threading.Event,
    active_cancel: CancellationToken,
) -> list[MutantOutcome]:
    if not candidates:
        return []
    worker_count = max(1, min(context.max_workers, len(candidates)))
    if context.sandbox_mode == "metapath":
        metapath_sandbox = MetaPathImportSandbox(context.repo_root)
        _verify_metapath_baseline(metapath_sandbox, candidates, context, active_cancel)
        return _run_metapath_batch(metapath_sandbox, candidates, context, worker_count, internal_cancel, active_cancel)
    return _run_shadow_batch(candidates, context, worker_count, internal_cancel, active_cancel)


def _sample_candidate_pool(  # ---- 1
    candidate_pool: Sequence[tuple[MutantCandidate, bool]],
    max_mutants: int | None,
) -> list[tuple[MutantCandidate, bool]]:
    """Sample uniformly across the full non-equivalent pool before covered/uncovered partitioning."""
    total = len(candidate_pool)
    if max_mutants is None or total <= max_mutants:
        return list(candidate_pool)
    return [
        candidate_pool[((2 * sample_index + 1) * total) // (2 * max_mutants)]
        for sample_index in range(max_mutants)
    ]


def _validate_mutation_targets(repo_root: Path, target_files: Sequence[Path]) -> tuple[Path, ...]:
    """Confine mutation targets inside repo_root, rejecting symlinks, non-regular files, and .bak."""
    resolved_root = repo_root.resolve()
    validated: list[Path] = []
    for raw_target in target_files:
        if is_quarantined_bak_path(raw_target):
            raise ValueError(f"Quarantined .bak target file is disallowed: {raw_target}")
        confined = resolve_confined_path(resolved_root, raw_target, reject_symlinks=True)
        if is_quarantined_bak_path(confined):
            raise ValueError(f"Quarantined .bak target file is disallowed: {raw_target}")
        entry_stat = os.lstat(confined)
        if not stat.S_ISREG(entry_stat.st_mode):
            raise ValueError(f"Mutation target must be a regular file: {raw_target}")
        validated.append(confined.relative_to(resolved_root))
    return tuple(validated)


def _prepare_candidates(
    config: MutationRunConfig,
    repo_root: Path,
    covered_map: Mapping[Path, frozenset[int]],
    *,
    optimize: int,
) -> tuple[list[MutantCandidate], list[MutantOutcome], int]:
    validated_targets = _validate_mutation_targets(repo_root, config.target_files)
    candidate_pool: list[tuple[MutantCandidate, bool]] = []
    equivalent_total = 0
    for rel_file in validated_targets:
        source_text = (repo_root / rel_file).read_text(encoding="utf-8")
        allowed = (
            config.allowed_lines_by_file.get(rel_file, frozenset())
            if config.allowed_lines_by_file is not None
            else None
        )
        candidates, eq_count = generate_mutants_for_source(
            source_text,
            str(rel_file),
            allowed_lines=allowed,
            optimize=optimize,
        )
        equivalent_total += eq_count
        covered_lines = covered_map.get(rel_file)
        for candidate in candidates:
            is_covered = covered_lines is None or candidate_intersects_lines(candidate, covered_lines)
            candidate_pool.append((candidate, is_covered))
    sampled_pool = _sample_candidate_pool(candidate_pool, config.max_mutants)
    to_execute: list[MutantCandidate] = []
    skipped_outcomes: list[MutantOutcome] = []
    for candidate, is_covered in sampled_pool:
        if is_covered:
            to_execute.append(candidate)
        else:
            skipped_outcomes.append(
                MutantOutcome(candidate, MutantStatus.UNCOVERED_SKIP.value, 0.0, "uncovered")
            )
    return to_execute, skipped_outcomes, equivalent_total


def _run_baseline_suite(
    repo_root: Path,
    python_exec: str,
    config: MutationRunConfig,
    active_cancel: CancellationToken,
) -> float:
    baseline_timeout = config.timeout_seconds if config.timeout_seconds is not None else 120.0
    baseline = run_isolated_command(
        [python_exec, *config.test_command],
        cwd=repo_root,
        timeout_seconds=baseline_timeout,
        cancel_event=active_cancel,
    )
    if baseline.exit_code != 0:
        detail = baseline.stderr[:300] or baseline.error or ""
        raise RuntimeError(f"Baseline test suite failed (exit {baseline.exit_code}): {detail}")
    return baseline.duration_seconds


def run_mutation_audit(  # ---- 2
    config: MutationRunConfig,
    *,
    cancel_event: CancellationToken | None = None,
) -> MutationReport:
    """Orchestrate the 5-phase Split Phase mutation pipeline with cancellation and parity."""
    if not config.test_command:
        raise ValueError("Test command must not be empty")
    if config.max_mutants is not None and config.max_mutants < 1:
        raise ValueError("max_mutants must be at least 1")
    if config.sandbox_mode == "metapath":
        validate_metapath_test_command(config.test_command)
    internal_cancel = threading.Event()
    active_cancel = CompositeCancellationToken(internal_cancel, cancel_event)
    repo_root = config.repo_root.resolve()
    validated_targets = _validate_mutation_targets(repo_root, config.target_files)
    python_exec = resolve_target_python(repo_root, config.python_executable)
    baseline_duration = _run_baseline_suite(repo_root, python_exec, config, active_cancel)

    mutant_timeout = (
        config.timeout_seconds
        if config.timeout_seconds is not None
        else max(2.0, baseline_duration * 5.0)
    )
    coverage_timeout = config.timeout_seconds if config.timeout_seconds is not None else max(30.0, mutant_timeout)
    covered_map = (
        collect_covered_lines(
            repo_root,
            validated_targets,
            python_exec,
            config.test_command,
            coverage_timeout,
            cancel_event=active_cancel,
        )
        if config.coverage_guided
        else {}
    )
    optimize_level = extract_optimize_level(config.test_command)
    to_execute, skipped_outcomes, equivalent_total = _prepare_candidates(
        config,
        repo_root,
        covered_map,
        optimize=optimize_level,
    )
    context = _BatchExecutionContext(
        repo_root=repo_root,
        sandbox_mode=config.sandbox_mode,
        python_executable=python_exec,
        test_command=config.test_command,
        timeout_seconds=mutant_timeout,
        max_workers=config.max_workers,
        exclude_globs=config.exclude_globs,
    )
    executed_outcomes = _execute_candidate_batch(to_execute, context, internal_cancel, active_cancel)
    return assemble_mutation_report(
        validated_targets,
        baseline_duration,
        [*executed_outcomes, *skipped_outcomes],
        equivalent_total,
        min_score_percent=config.min_score_percent,
    )


# ======== 노트 ========
# 1 무편향 균등 변이 샘플링 및 다중 행 커버리지 교차 판정
#   설명: max_mutants 샘플링을 covered/uncovered 분할 전 전체 비동치 풀에 결정론적 균등 적용해 Papadakis 변이 점수 왜곡을 막고, candidate_intersects_lines로 Python 3.14 다중 행 if/return 미커버 오분류를 교정한다.
#   관련: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf), PEP 626, ISO/IEC/IEEE 29119-4:2021
#   개념: 변이 샘플링 무편향성 · 다중 행 커버리지 가지치기 건전성
# 2 병렬 변이 워커 즉시 취소 전파
#   설명: CompositeCancellationToken · await_future_interruptibly · cancel_futures=True 조합으로 --workers > 1 실행 중 SIGTERM/SIGINT 수신 시 모든 워커 서브프로세스 그룹을 즉각 회수한다.
#   관련: cli_runtime.py, POSIX.1-2024 Signal Cancellation, tests/test_concurrency_and_signals.py, 리팩터링 2판(Split Phase)
#   개념: 협력적 취소 · Split Phase 파이프라인
