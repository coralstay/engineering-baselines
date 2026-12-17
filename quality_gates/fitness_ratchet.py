# ---
# title: quality-gates-fitness-ratchet
# description: Architectural Fitness 멀티셋 래칫 베이스라인(지문별 개별 상한 목록 저장 · Best-Fit 매칭 · 2배 비대화 우회 차단)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 래칫 베이스라인은 동일 지문(예: 조건부 분기 내 동일 이름 함수 2개)의 예산을 단일 정수로 합산(71+71=142)해
#   한 함수를 삭제하고 남은 함수를 140줄로 2배 비대화해도 통과하는 우회 결함이 있었다.
#   지문별 정렬 멀티셋([71, 71])과 최소 적합(best-fit) 매칭으로 우회를 원천 차단한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외 — Evolutionary Ratchets),
#   레거시코드활용전략(Michael Feathers), 데이터 중심 어플리케이션 설계(원자적 파일 갱신).
#   참고 표준: ISO/IEC 25010:2023 Maintainability — Analysability.
# [동작] 입력: 베이스라인 JSON 경로 및 FitnessViolation 목록 →
#   처리: 지문별 정렬된 개별 상한 목록(list[int]) 원자적 저장(구 단일 int 포맷 하위 호환 로딩),
#   bisect_left 최소 적합 매칭으로 개별 위반이 기존 단일 상한 이하일 때만 억제 →
#   출력: 미억제 활성 위반 목록 및 베이스라인 억제 건수
# [확인] tests/test_quality_gates_fitness.py(2배 비대화 우회 차단, 신규 추가 차단, 순서 독립성, 구 포맷 호환),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 베이스라인 JSON은 도구 버전 간 스키마 v1을 따르며 외부 수동 편집 시 음수·불리언 항목은 ValueError로 거부한다.

from __future__ import annotations

import bisect
import json
import os
import stat
from collections.abc import Mapping, Sequence
from pathlib import Path

from quality_gates.fitness_models import FitnessViolation
from quality_gates.shared import (
    SCHEMA_VERSION,
    atomic_write_text,
    is_quarantined_bak_path,
    resolve_confined_path,
)


def _parse_budget_entry(key: str, raw_value: object) -> tuple[int, ...]:
    if isinstance(raw_value, bool):
        raise TypeError(f"Baseline entry {key!r} must be a non-negative integer or list of integers")
    if isinstance(raw_value, int):
        if raw_value < 0:
            raise ValueError(f"Baseline entry {key!r} must be non-negative")
        return (raw_value,)
    if isinstance(raw_value, list):
        parsed: list[int] = []
        for item in raw_value:
            if isinstance(item, bool) or not isinstance(item, int) or item < 0:
                raise ValueError(f"Baseline entry {key!r} contains invalid budget value: {item!r}")
            parsed.append(item)
        return tuple(sorted(parsed))
    raise TypeError(f"Baseline entry {key!r} must be a non-negative integer or list of integers")


def load_ratchet_baseline(
    baseline_path: Path,
    *,
    repo_root: Path | None = None,
) -> dict[str, tuple[int, ...]]:
    """Load and validate ratchet baseline rejecting symlinks, non-regular files, and .bak paths."""
    if repo_root is not None:
        baseline_path = resolve_confined_path(repo_root, baseline_path, reject_symlinks=True)
    elif baseline_path.is_symlink():
        raise ValueError(f"Baseline path must not be a symlink: {baseline_path}")
    if is_quarantined_bak_path(baseline_path):
        raise ValueError(f"Quarantined .bak baseline path is disallowed: {baseline_path}")
    if not baseline_path.exists():
        return {}
    entry_stat = os.lstat(baseline_path)
    if not stat.S_ISREG(entry_stat.st_mode):
        raise ValueError(f"Baseline path is not a regular file: {baseline_path}")
    raw_data = json.loads(baseline_path.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise TypeError(f"Baseline JSON root must be an object: {baseline_path}")
    entries = raw_data.get("entries", {})
    if not isinstance(entries, dict):
        raise TypeError(f"Baseline 'entries' must be a JSON object: {baseline_path}")
    validated: dict[str, tuple[int, ...]] = {}
    for key, value in entries.items():
        validated[str(key)] = _parse_budget_entry(str(key), value)
    return validated


def save_ratchet_baseline(  # ---- 1
    baseline_path: Path,
    violations: Sequence[FitnessViolation],
    *,
    repo_root: Path | None = None,
) -> None:
    """Persist ratchet baseline atomically storing sorted per-occurrence budget multisets."""
    if repo_root is not None:
        baseline_path = resolve_confined_path(repo_root, baseline_path, reject_symlinks=True)
    elif baseline_path.is_symlink():
        raise ValueError(f"Baseline path must not be a symlink: {baseline_path}")
    if is_quarantined_bak_path(baseline_path):
        raise ValueError(f"Quarantined .bak baseline path is disallowed: {baseline_path}")
    if baseline_path.exists() and baseline_path.is_dir():
        raise ValueError(f"Baseline path is a directory: {baseline_path}")
    grouped: dict[str, list[int]] = {}
    for violation in sorted(violations, key=lambda item: (item.fingerprint, item.actual_value)):
        cost = max(1, violation.actual_value)
        grouped.setdefault(violation.fingerprint, []).append(cost)
    entries = {fingerprint: sorted(costs) for fingerprint, costs in sorted(grouped.items())}
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "arch-fitness",
        "entries": entries,
    }
    atomic_write_text(
        baseline_path,
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        allowed_root=repo_root,
    )


def _normalize_budget_pool(
    baseline_map: Mapping[str, int | Sequence[int]],
) -> dict[str, list[int]]:
    pool: dict[str, list[int]] = {}
    for fingerprint, raw_budget in baseline_map.items():
        if isinstance(raw_budget, int):
            pool[fingerprint] = [raw_budget]
        else:
            pool[fingerprint] = sorted(int(value) for value in raw_budget)
    return pool


def apply_ratchet_baseline(
    violations: Sequence[FitnessViolation],
    baseline_map: Mapping[str, int | Sequence[int]],
) -> tuple[list[FitnessViolation], int]:
    """Suppress baselined violations via best-fit multiset matching so bloat cannot transfer budgets."""
    remaining_caps = _normalize_budget_pool(baseline_map)
    active_violations: list[FitnessViolation] = []
    baselined_count = 0
    for violation in violations:
        cost = max(1, violation.actual_value)
        caps = remaining_caps.get(violation.fingerprint)
        if caps:
            match_index = bisect.bisect_left(caps, cost)
            if match_index < len(caps):
                caps.pop(match_index)
                baselined_count += 1
                continue
        active_violations.append(violation)
    return active_violations, baselined_count


# ======== 노트 ========
# 1 지문별 정렬 멀티셋 래칫 예산
#   설명: 합산 정수(142) 대신 정렬 멀티셋([71, 71])과 bisect_left 최소 적합 매칭을 사용해 삭제-비대화 예산 이전을 차단한다.
#   관련: Building Evolutionary Architectures 2nd Ed.(Evolutionary Ratchets), 레거시코드활용전략, tests/test_quality_gates_fitness.py
#   개념: 진화적 래칫 · 멀티셋 Best-Fit 매칭
