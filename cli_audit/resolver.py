# ---
# title: cli-audit-resolver
# description: OS 실행파일 경로 및 PATH 해석기(PathExecutableResolver — ExecutableResolver Driven Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 cli_audit/resolver.py는 os.path.abspath 어휘 정규화로 심볼릭 링크+'..' 조합 시 다른 바이너리를
#   실행하는 CWE-59/CWE-22 불일치, `~//...`의 루트 탈출 및 `~user` 격리 env 우회, 빈 PATH 세그먼트의 CWD 하이재킹을
#   허용했다. 커널 기반 부모 해석+samefile 검증, 엄격 틸드 치환, 빈 PATH 제거로 fail-closed 보증한다.
#   참고 도서: 만들면서 배우는 클린아키텍처(Driven Adapter), 클린 소프트웨어(SRP · CCP), 굳코드 배드코드(방어적 프로그래밍·경계 입력 검증),
#   실용주의 프로그래머(단정적 프로그래밍), Efficient Linux at the Command Line(POSIX execvp).
#   참고 표준: MITRE CWE-59 (https://cwe.mitre.org/data/definitions/59.html), MITRE CWE-22 (https://cwe.mitre.org/data/definitions/22.html),
#   MITRE CWE-427 (https://cwe.mitre.org/data/definitions/427.html), OWASP ASVS v5.0 V5.3.2,
#   POSIX.1-2024 §2.6.1 Tilde Expansion, ISO/IEC 25010:2023 Maintainability.
# [동작] 입력: CLI 명령명 또는 실행 파일 경로(~·상대경로 포함) 및 선택적 명시 env 매핑 →
#   처리: NUL/빈 입력 차단, `~//...` 루트 리셋 및 명시 env 하 `~user` 차단, 빈 PATH 항목 제거,
#   부모 디렉터리 커널 해석 + 최종 basename 보존 후 os.path.samefile(invocation, canonical) 불변식 검증 →
#   출력: ResolvedExecutable 불변 값 객체
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_adapters.py, tests/test_cli_audit_properties.py, tests/test_cli_audit_core.py,
#   tests/test_fault_injection.py, tests/test_concurrency_and_signals.py,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX 실행 권한 비트(os.X_OK)와 심볼릭 링크 시맨틱을 기준으로 판단한다.

"""POSIX executable path and PATH resolver adapter for cli_audit."""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping
from pathlib import Path

from cli_audit.models import ResolvedExecutable


def _join_home_suffix(configured_home: str, target: str) -> Path:
    suffix = target[1:].lstrip("/") if target.startswith("~/") else ""
    return Path(configured_home) / suffix if suffix else Path(configured_home)


def _expand_user_path(target: str, env: Mapping[str, str] | None) -> Path:
    if not target.startswith("~"):
        return Path(target)
    is_current_home = target == "~" or target.startswith("~/")
    if env is not None:
        if not is_current_home:
            raise RuntimeError(
                f"User-specific tilde expansion is disallowed with explicit environment: {target!r}"
            )
        configured_home = env.get("HOME")
        if not configured_home:
            raise RuntimeError("HOME is not set in provided environment")
        return _join_home_suffix(configured_home, target)
    if is_current_home and os.environ.get("HOME"):
        return _join_home_suffix(os.environ["HOME"], target)
    return Path(target).expanduser()


def _sanitize_search_path(search_path: str | None) -> str:
    """Strip empty PATH segments so leading/trailing/double colons cannot hijack from CWD."""
    if not search_path:
        return ""
    return os.pathsep.join(entry for entry in search_path.split(os.pathsep) if entry)


def _compute_verified_invocation_path(candidate: Path, canonical: Path) -> str:
    """Resolve ancestor dirs via kernel while preserving final basename and verifying samefile."""
    if candidate.name in ("", ".", ".."):
        raise RuntimeError(f"Executable path must end with a regular file name: {str(candidate)!r}")
    resolved_parent = candidate.parent.resolve()
    invocation_path = str(resolved_parent / candidate.name)
    if not os.path.samefile(invocation_path, str(canonical)):
        raise RuntimeError(
            f"Invocation path {invocation_path!r} diverges from canonical executable {str(canonical)!r}"
        )
    return invocation_path


def _diagnose_missing_path_command(target: str, search_path: str | None) -> str:
    """Inspect PATH entries to distinguish broken symlinks and missing +x from not-found."""
    if not search_path:
        return f"Command not found on PATH: {target}"
    for directory_entry in search_path.split(os.pathsep):
        if not directory_entry:
            continue
        candidate = Path(directory_entry) / target
        if candidate.is_symlink() and not candidate.exists():
            return f"Broken symlink on PATH: {candidate}"
        if candidate.exists() and candidate.is_file() and not os.access(candidate, os.X_OK):
            return f"Command on PATH is not executable (missing +x): {candidate}"
    return f"Command not found on PATH: {target}"


def _resolve_explicit_path(
    target: str,
    env: Mapping[str, str] | None = None,
) -> ResolvedExecutable:
    candidate = _expand_user_path(target, env)
    if not candidate.exists():
        if candidate.is_symlink():
            return ResolvedExecutable(None, None, f"Broken symlink: {target}")
        return ResolvedExecutable(None, None, f"Path does not exist: {target}")
    if not candidate.is_file():
        return ResolvedExecutable(None, None, f"Path is not a regular file: {target}")
    if not os.access(candidate, os.X_OK):
        return ResolvedExecutable(None, None, f"File is not executable (missing +x): {target}")
    canonical = candidate.resolve()
    invocation_path = _compute_verified_invocation_path(candidate, canonical)
    return ResolvedExecutable(invocation_path, str(canonical), None)


def _resolve_path_command(
    target: str,
    env: Mapping[str, str] | None = None,
) -> ResolvedExecutable:
    raw_search_path = os.environ.get("PATH") if env is None else env.get("PATH", "")
    sanitized_path = _sanitize_search_path(raw_search_path)
    if not sanitized_path:
        return ResolvedExecutable(None, None, f"Command not found on PATH: {target}")
    found_path = shutil.which(target, path=sanitized_path)
    if found_path is None:
        return ResolvedExecutable(None, None, _diagnose_missing_path_command(target, sanitized_path))
    found_candidate = Path(found_path)
    canonical = found_candidate.resolve()
    if not canonical.is_file():
        return ResolvedExecutable(None, None, f"Resolved path is not a regular file: {canonical}")
    if not os.access(canonical, os.X_OK):
        return ResolvedExecutable(None, None, f"Resolved path is not executable: {canonical}")
    invocation_path = _compute_verified_invocation_path(found_candidate, canonical)
    return ResolvedExecutable(invocation_path, str(canonical), None)


def _has_explicit_path_syntax(target: str) -> bool:
    return target.startswith("~") or os.sep in target or bool(os.altsep and os.altsep in target)


class PathExecutableResolver:  # ---- 1
    """Resolve explicit paths (~ included) and PATH commands preserving POSIX argv[0]."""

    def resolve(
        self,
        target: str,
        env: Mapping[str, str] | None = None,
    ) -> ResolvedExecutable:
        """Resolve target command or path into invocation and canonical paths."""
        if not target:
            return ResolvedExecutable(None, None, "Target command or path must not be empty")
        if "\x00" in target:
            return ResolvedExecutable(None, None, "Target path contains invalid NUL byte")
        try:
            if _has_explicit_path_syntax(target):
                return _resolve_explicit_path(target, env=env)
            return _resolve_path_command(target, env=env)
        except (OSError, ValueError, RuntimeError) as resolution_error:
            detail = f"Failed to resolve target {target!r}: {resolution_error}"
            return ResolvedExecutable(None, None, detail)


# ======== 노트 ========
# 1 심볼릭 링크 argv[0] 경로 분리 및 samefile 불변식 검증
#   설명: 부모 디렉터리는 커널로 해석하고 최종 basename만 보존해 symlink+'..' 어휘 불일치(CWE-59)를 차단하며 os.path.samefile로 정규 경로 일치를 단언한다.
#   관련: POSIX.1-2024 execvp(3), CWE-59, CWE-22, CWE-427, OWASP ASVS v5.0 V5.3.2, 굳코드 배드코드, 실용주의 프로그래머
#   개념: 실행 파일 해석 · 심볼릭 링크 보존 · Fail-Closed 경로 검증
