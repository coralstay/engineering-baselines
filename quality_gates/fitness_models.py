# ---
# title: quality-gates-fitness-models
# description: Architectural Fitness 값 객체(FitnessThresholds · FitnessViolation · ModuleCoupling · FitnessReport) 및 파일 탐색 모듈
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-17'
# ---
# [왜] 1,107줄 단일 fitness.py에서 값 객체·파일 탐색·버전 파싱을 리프 모듈로 분리하고,
#   기존 os.walk()의 권한 오류 무음 통과(CWE-636), FIFO 무한 대기(CWE-400), 심볼릭 링크/경로 탈출(CWE-22/59),
#   상위 *.bak 디렉터리 및 심볼릭 링크 *.bak 격리 우회를 os.lstat·onerror·resolve_confined_path로 원천 차단한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts(Ch.7 적정 세분화), 클린 소프트웨어(SRP · ADP · SDP),
#   굳코드 배드코드(오류 은폐 금지 · 방어적 경계 검증), 실용주의 프로그래머(Crash Early · Dead Programs Tell No Lies),
#   Building Evolutionary Architectures 2nd Ed.(Neal Ford 외).
#   참고 표준: OWASP ASVS v5.0 V5.2.5/V5.3.2, MITRE CWE-22/CWE-59/CWE-400/CWE-636, NIST SP 800-218 SSDF PW.5/PW.7,
#   ISO/IEC 25010:2023 Maintainability — Modularity, dev-toolchain decision-26.
# [동작] 입력: 경로 목록, 저장소 루트, exclude_globs, 버전 문자열 →
#   처리: 저장소 경계 고정, os.walk onerror 전파, *.bak 디렉터리/파일 무조건 격리, os.lstat로 심볼릭 링크·FIFO·특수파일 거부 →
#   출력: 불변 값 객체(FitnessThresholds, FitnessViolation, ModuleCoupling, FitnessReport, ParsedModule) 및 안전 파일 목록
# [확인] tests/test_quality_gates_fitness.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] exclude_globs 매칭은 POSIX 슬래시 기준 상대 경로를 기준으로 수행한다.

from __future__ import annotations

import ast
import fnmatch
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

from quality_gates.shared import is_quarantined_bak_path, resolve_confined_path

_SKIP_DIRECTORIES = frozenset({".git", "__pycache__", ".venv", ".ruff_cache", ".pytest_cache", ".mypy_cache"})


class ImportLayer(str, Enum):
    """3-layer import classification preventing TYPE_CHECKING false positives (AE-F02)."""

    RUNTIME_TOPLEVEL = "RUNTIME_TOPLEVEL"
    LAZY_FUNCTION = "LAZY_FUNCTION"
    TYPE_CHECKING = "TYPE_CHECKING"


@dataclass(frozen=True)
class FitnessThresholds:
    """Configurable architectural thresholds anchored to Code Complete 2 and Neal Ford."""

    max_function_lines: int = 65
    max_parameters: int = 7
    max_nesting_depth: int = 3
    max_cyclomatic_complexity: int = 12
    max_internal_fan_out: int = 12
    max_total_imports: int = 15
    target_python: str = "3.9"
    check_naming: bool = True
    check_pipe_isolation: bool = True


@dataclass(frozen=True)
class FitnessViolation:
    """Immutable record of one architectural fitness rule breach."""

    rule_id: str
    severity: str
    file_path: str
    symbol_name: str
    line_number: int
    actual_value: int
    threshold_value: int
    message: str
    fingerprint: str


@dataclass(frozen=True)
class ModuleCoupling:
    """Robert C. Martin module coupling metrics (Ca, Ce, Instability I)."""

    module_name: str
    file_path: str
    efferent_internal: int
    afferent_internal: int
    total_imports: int
    instability: float


@dataclass(frozen=True)
class FitnessReport:
    """Aggregated architectural fitness evaluation report."""

    schema_version: int
    tool: str
    version: str
    verdict: str
    target_files: tuple[str, ...]
    violations: tuple[FitnessViolation, ...]
    baselined_count: int
    new_violation_count: int
    coupling_metrics: tuple[ModuleCoupling, ...]


@dataclass(frozen=True)
class ParsedModule:
    """Internal parsed representation shared across fitness rule evaluators."""

    module_name: str
    relative_path: str
    tree: ast.Module
    has_future_annotations: bool
    is_package: bool = False


def parse_target_python_version(version_text: str) -> tuple[int, int]:
    """Parse and validate a '<major>.<minor>' Python version string such as '3.9'."""
    parts = version_text.strip().split(".")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        raise ValueError(f"Invalid --target-python version {version_text!r}; expected '<major>.<minor>' (e.g. '3.9')")
    major, minor = int(parts[0]), int(parts[1])
    if major < 2:
        raise ValueError(f"Unsupported --target-python version {version_text!r}")
    return major, minor


def make_violation(
    rule_id: str,
    severity: str,
    file_path: str,
    symbol_name: str,
    line_number: int,
    metric_pair: tuple[int, int],
    message: str,
) -> FitnessViolation:
    """Construct an immutable FitnessViolation with deterministic fingerprint."""
    actual_value, threshold_value = metric_pair
    fingerprint = f"{rule_id}:{file_path}:{symbol_name}"
    return FitnessViolation(
        rule_id=rule_id,
        severity=severity,
        file_path=file_path,
        symbol_name=symbol_name,
        line_number=line_number,
        actual_value=actual_value,
        threshold_value=threshold_value,
        message=message,
        fingerprint=fingerprint,
    )


def matches_exclude_globs(relative_posix: str, exclude_globs: Sequence[str]) -> bool:
    """Return True when relative_posix matches any configured glob exclusion pattern."""
    if not exclude_globs:
        return False
    posix_path = PurePosixPath(relative_posix)
    for pattern in exclude_globs:
        normalized = pattern.replace("\\", "/")
        if fnmatch.fnmatch(relative_posix, normalized):
            return True
        if normalized.endswith("/**"):
            prefix = normalized[:-3].rstrip("/")
            if prefix and (relative_posix == prefix or relative_posix.startswith(prefix + "/")):
                return True
        if posix_path.match(normalized):
            return True
    return False


def relative_display_path(file_path: Path, repo_root: Path) -> str:
    """Format file_path relative to repo_root when inside the repo, else absolute."""
    try:
        return str(file_path.resolve().relative_to(repo_root.resolve()))
    except ValueError:
        return str(file_path)


def _is_excluded_python_file(file_path: Path, resolved_root: Path, exclude_globs: Sequence[str]) -> bool:
    if not exclude_globs:
        return False
    rel_posix = relative_display_path(file_path, resolved_root).replace(os.sep, "/")
    return matches_exclude_globs(rel_posix, exclude_globs)


def _raise_walk_error(walk_error: OSError) -> None:
    """Propagate os.walk permission/IO errors fail-closed instead of silently passing (CWE-636)."""
    raise walk_error


def _should_prune_directory(
    dir_path: Path,
    dir_name: str,
    resolved_root: Path,
    exclude_globs: Sequence[str],
) -> bool:
    if dir_name in _SKIP_DIRECTORIES or dir_name.lower().endswith(".bak"):
        return True
    if dir_path.is_symlink():
        return True
    if not exclude_globs:
        return False
    try:
        rel_posix = dir_path.relative_to(resolved_root).as_posix()
    except ValueError:
        return True
    return matches_exclude_globs(rel_posix, exclude_globs)


def _validate_walked_python_file(
    entry_path: Path,
    resolved_root: Path,
    exclude_globs: Sequence[str],
) -> Path | None:
    try:
        rel_posix = entry_path.relative_to(resolved_root).as_posix()
    except ValueError as escape_error:
        raise ValueError(f"Discovered path escapes repository root: {entry_path}") from escape_error
    entry_stat = os.lstat(entry_path)
    if stat.S_ISLNK(entry_stat.st_mode):
        raise ValueError(f"Symlinked Python source is disallowed: {rel_posix}")
    if not stat.S_ISREG(entry_stat.st_mode):
        raise ValueError(f"Non-regular Python file is disallowed: {rel_posix}")
    if is_quarantined_bak_path(entry_path):
        return None
    if exclude_globs and matches_exclude_globs(rel_posix, exclude_globs):
        return None
    resolved_file = entry_path.resolve()
    try:
        resolved_file.relative_to(resolved_root)
    except ValueError as escape_error:
        raise ValueError(f"Resolved path escapes repository root: {rel_posix}") from escape_error
    return resolved_file


def _collect_directory_python_files(
    directory: Path,
    resolved_root: Path,
    exclude_globs: Sequence[str],
    collected: list[Path],
) -> None:
    for current_dir, dir_names, file_names in os.walk(directory, onerror=_raise_walk_error):
        current_path = Path(current_dir)
        dir_names[:] = sorted(
            name
            for name in dir_names
            if not _should_prune_directory(current_path / name, name, resolved_root, exclude_globs)
        )
        for file_name in sorted(file_names):
            if not file_name.endswith(".py") or file_name.lower().endswith(".bak"):
                continue
            validated = _validate_walked_python_file(
                current_path / file_name,
                resolved_root,
                exclude_globs,
            )
            if validated is not None:
                collected.append(validated)


def discover_python_files(
    root_paths: Sequence[Path],
    repo_root: Path,
    exclude_globs: Sequence[str] = (),
) -> list[Path]:
    """Deterministically collect confined regular Python files rejecting symlinks, FIFOs, and .bak."""
    resolved_root = repo_root.resolve()
    collected: list[Path] = []
    for raw_path in root_paths:
        confined = resolve_confined_path(repo_root, raw_path, reject_symlinks=True)
        if is_quarantined_bak_path(raw_path) or is_quarantined_bak_path(confined):
            continue
        entry_stat = os.lstat(confined)
        if stat.S_ISDIR(entry_stat.st_mode):
            _collect_directory_python_files(confined, resolved_root, exclude_globs, collected)
        elif stat.S_ISREG(entry_stat.st_mode):
            if confined.suffix == ".py" and not _is_excluded_python_file(
                confined,
                resolved_root,
                exclude_globs,
            ):
                collected.append(confined)
        else:
            raise ValueError(f"Non-regular path is disallowed: {raw_path}")
    return sorted(set(collected))


def file_to_module_name(file_path: Path, repo_root: Path) -> str:
    """Convert a Python file path under repo_root into its dotted module name."""
    try:
        relative = file_path.resolve().relative_to(repo_root.resolve())
    except ValueError:
        relative = Path(file_path.name)
    parts = list(relative.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else relative.stem


def has_future_annotations(tree: ast.Module) -> bool:
    """Return True when the module enables PEP 563 postponed annotation evaluation."""
    for statement in tree.body:
        if (
            isinstance(statement, ast.ImportFrom)
            and statement.module == "__future__"
            and any(alias.name == "annotations" for alias in statement.names)
        ):
            return True
    return False
