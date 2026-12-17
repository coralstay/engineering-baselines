# ---
# title: quality-gates-mutation-sandboxes
# description: MutationSandbox Driven Adapters(ShadowCopySandbox 전 확장자 픽스처 복사 · MetaPathImportSandbox __file__ 원위치 보존)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 ShadowCopySandbox는 심볼릭 링크를 역참조 복사해 저장소 외부 파일과 *.bak 파일을 유출했고,
#   execute_mutant() finally 복구가 변이가 심은 심볼릭 링크를 따라가 호스트 파일을 덮어쓰고 권한을 약화시켰다(CWE-59/367).
#   또한 MetaPathImportSandbox는 Python -I/-E/-S 플래그에서 무음 통과했다(CWE-636). O_NOFOLLOW 복구·경계 검증·훅 센티넬로 봉쇄한다.
#   참고 도서: 만들면서 배우는 클린아키텍처(Ports & Adapters), 클린 소프트웨어(LSP · SRP), 굳코드 배드코드(불변식 강제 · 침묵 실패 금지),
#   실용주의 프로그래머(Crash Early), 데이터 중심 어플리케이션 설계(Ch.8 격리 경계), 리팩터링 2판(Extract Module).
#   참고 표준: OWASP ASVS v5.0 V5.2.5/V5.3.2, MITRE CWE-22/CWE-59/CWE-367/CWE-636, NIST SP 800-218 SSDF PW.7,
#   ISO/IEC 25010:2023 Maintainability (Modifiability, Testability), Python importlib Docs.
# [동작] 입력: 저장소 루트, MutantCandidate, Python 실행파일, 테스트 명령, 타임아웃, 선택적 CancellationToken →
#   처리: ShadowCopySandbox(심볼릭 링크·*.bak·외부 파일 배제 복사 + O_NOFOLLOW/O_EXCL/fchmod 안전 복구) 또는
#   MetaPathImportSandbox(-I/-E/-S 거부 + 경계 검증 + _ORIGIN 보존 + 활성화 센티넬 검증)로 격리 실행 →
#   출력: MutantOutcome 또는 기준선 ProcessExecutionResult
# [확인] tests/test_quality_gates_mutation.py(.yaml/.csv 픽스처 + __file__ 상대 경로 + Shadow↔MetaPath LSP 동치성),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 10MiB를 초과하는 대용량 바이너리 파일은 ShadowCopySandbox 복사 대상에서 제외해 디스크 증폭을 방지한다.

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from quality_gates.fitness_models import matches_exclude_globs
from quality_gates.mutation_coverage import validate_metapath_test_command
from quality_gates.mutation_models import MutantCandidate, MutantOutcome, MutantStatus
from quality_gates.shared import (
    CancellationToken,
    ProcessExecutionResult,
    is_quarantined_bak_path,
    resolve_confined_path,
    run_isolated_command,
)

_SANDBOX_SKIP_DIRS = frozenset(
    {".git", "__pycache__", ".ruff_cache", ".pytest_cache", ".venv", ".mypy_cache", ".hypothesis"}
)
_SANDBOX_SKIP_SUFFIXES = frozenset({".bak", ".pyc", ".pyo"})
_MAX_SANDBOX_FILE_BYTES = 10 * 1024 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_HOOK_SENTINEL_FILENAME = "hook_activated.flag"


def outcome_from_execution(candidate: MutantCandidate, execution: Any) -> MutantOutcome:
    """Translate a ProcessExecutionResult into a typed MutantOutcome."""
    if getattr(execution, "cancelled", False):
        return MutantOutcome(candidate, MutantStatus.ERROR.value, execution.duration_seconds, "Cancelled")
    if execution.timed_out:
        return MutantOutcome(candidate, MutantStatus.TIMEOUT.value, execution.duration_seconds, execution.error or "timeout")
    if execution.error is not None:
        return MutantOutcome(candidate, MutantStatus.ERROR.value, execution.duration_seconds, execution.error)
    if execution.exit_code != 0:
        return MutantOutcome(candidate, MutantStatus.KILLED.value, execution.duration_seconds, f"exit {execution.exit_code}")
    return MutantOutcome(candidate, MutantStatus.SURVIVED.value, execution.duration_seconds, "tests passed")


def _should_skip_copy_path(relative_path: Path, exclude_globs: Sequence[str]) -> bool:
    if any(part in _SANDBOX_SKIP_DIRS for part in relative_path.parts):
        return True
    if relative_path.suffix.lower() in _SANDBOX_SKIP_SUFFIXES or is_quarantined_bak_path(relative_path):
        return True
    return bool(exclude_globs and matches_exclude_globs(relative_path.as_posix(), exclude_globs))


def _copy_file_if_eligible(source_file: Path, destination: Path, repo_root: Path) -> None:
    try:
        entry_stat = os.lstat(source_file)
    except OSError:
        return
    if stat.S_ISLNK(entry_stat.st_mode) or not stat.S_ISREG(entry_stat.st_mode):
        return
    if entry_stat.st_size > _MAX_SANDBOX_FILE_BYTES or is_quarantined_bak_path(source_file):
        return
    try:
        source_file.resolve().relative_to(repo_root)
        shutil.copy2(source_file, destination, follow_symlinks=False)
    except (OSError, ValueError):
        return


def _populate_shadow_directory(  # ---- 1
    repo_root: Path,
    sandbox_root: Path,
    exclude_globs: Sequence[str] = (),
) -> None:
    """Copy confined regular non-symlink, non-.bak repository files up to 10 MiB."""
    resolved_repo = repo_root.resolve()
    for current_dir, dir_names, file_names in os.walk(resolved_repo):
        current_path = Path(current_dir)
        dir_names[:] = sorted(
            name
            for name in dir_names
            if name not in _SANDBOX_SKIP_DIRS
            and not name.lower().endswith(".bak")
            and not (current_path / name).is_symlink()
        )
        rel_dir = current_path.relative_to(resolved_repo)
        target_dir = sandbox_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for file_name in sorted(file_names):
            rel_file = rel_dir / file_name
            if not _should_skip_copy_path(rel_file, exclude_globs):
                _copy_file_if_eligible(current_path / file_name, sandbox_root / rel_file, resolved_repo)
    venv_dir = resolved_repo / ".venv"
    if venv_dir.is_dir() and not venv_dir.is_symlink() and not (sandbox_root / ".venv").exists():
        os.symlink(str(venv_dir), str(sandbox_root / ".venv"))


def _validate_sandbox_target(root: Path, target_rel: Path) -> Path:
    if target_rel.is_absolute():
        raise ValueError(f"Sandbox target path must be relative: {target_rel}")
    if is_quarantined_bak_path(target_rel):
        raise ValueError(f"Quarantined .bak target path is disallowed: {target_rel}")
    confined = resolve_confined_path(root, target_rel, reject_symlinks=True)
    if is_quarantined_bak_path(confined):
        raise ValueError(f"Quarantined .bak target path is disallowed: {target_rel}")
    entry_stat = os.lstat(confined)
    if not stat.S_ISREG(entry_stat.st_mode):
        raise ValueError(f"Sandbox target must be a regular file: {target_rel}")
    return confined


def _assert_symlink_free_ancestors(sandbox_root: Path, rel_parent: Path) -> None:
    current = sandbox_root
    for part in rel_parent.parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"Relative parent escapes sandbox root: {rel_parent}")
        current = current / part
        entry_stat = os.lstat(current)
        if stat.S_ISLNK(entry_stat.st_mode) or not stat.S_ISDIR(entry_stat.st_mode):
            raise RuntimeError(f"Sandbox ancestor directory was replaced or symlinked: {current}")


def _read_regular_file_nofollow(target_path: Path) -> tuple[bytes, int]:
    file_descriptor = os.open(str(target_path), os.O_RDONLY | _O_NOFOLLOW)
    try:
        file_stat = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise ValueError(f"Sandbox target is not a regular file: {target_path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(file_descriptor, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks), stat.S_IMODE(file_stat.st_mode)
    finally:
        os.close(file_descriptor)


def _replace_file_nofollow(sandbox_root: Path, target_rel: Path, payload: bytes, mode: int) -> None:
    """Unlink target (defeating planted symlinks) and recreate safely via O_EXCL|O_NOFOLLOW + fchmod."""
    _assert_symlink_free_ancestors(sandbox_root, target_rel.parent)
    sandbox_target = sandbox_root / target_rel
    if os.path.lexists(str(sandbox_target)):
        os.unlink(str(sandbox_target))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
    file_descriptor = os.open(str(sandbox_target), flags, mode)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(file_descriptor, view)
            view = view[written:]
        os.fchmod(file_descriptor, mode)
    finally:
        os.close(file_descriptor)


class ShadowCopySandbox:
    """Reusable temp-directory sandbox copying repository files so Path(__file__).resolve() stays isolated (AE-M04)."""

    def __init__(self, repo_root: Path, *, exclude_globs: Sequence[str] = ()) -> None:
        self._repo_root = repo_root.resolve()
        self._temp_dir = tempfile.TemporaryDirectory(prefix="mut_shadow_")
        self.sandbox_root = Path(self._temp_dir.name).resolve()
        _populate_shadow_directory(self._repo_root, self.sandbox_root, exclude_globs=exclude_globs)

    def close(self) -> None:
        self._temp_dir.cleanup()

    def __enter__(self) -> ShadowCopySandbox:
        return self

    def __exit__(self, _exc_type: object, _exc_value: object, _exc_tb: object) -> None:
        self.close()

    def verify_baseline(
        self,
        python_executable: str,
        test_command: Sequence[str],
        timeout_seconds: float,
        *,
        cancel_event: CancellationToken | None = None,
    ) -> ProcessExecutionResult:
        """Verify unmodified tests pass inside the shadow copy so missing fixtures cannot fake KILLED."""
        return run_isolated_command(
            [python_executable, *test_command],
            cwd=self.sandbox_root,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )

    def execute_mutant(
        self,
        candidate: MutantCandidate,
        python_executable: str,
        test_command: Sequence[str],
        timeout_seconds: float,
        *,
        cancel_event: CancellationToken | None = None,
    ) -> MutantOutcome:
        target_rel = Path(candidate.file_path)
        sandbox_target = _validate_sandbox_target(self.sandbox_root, target_rel)
        original_bytes, original_mode = _read_regular_file_nofollow(sandbox_target)
        try:
            _replace_file_nofollow(
                self.sandbox_root,
                target_rel,
                candidate.mutated_source.encode("utf-8"),
                original_mode,
            )
            execution = run_isolated_command(
                [python_executable, *test_command],
                cwd=self.sandbox_root,
                timeout_seconds=timeout_seconds,
                cancel_event=cancel_event,
            )
            return outcome_from_execution(candidate, execution)
        finally:
            _replace_file_nofollow(self.sandbox_root, target_rel, original_bytes, original_mode)


def _path_to_dotted_module(relative_path: Path) -> str:
    without_suffix = relative_path.with_suffix("")
    parts = list(without_suffix.parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _write_sitecustomize_hook(  # ---- 2
    hook_path: Path,
    module_name: str,
    origin_path: str,
    payload_file: Path,
    *,
    is_package: bool = False,
    package_dir: str = "",
    sentinel_file: Path | None = None,
) -> None:
    """Inject MetaPathFinder preserving original __file__ and optionally writing activation sentinel."""
    sentinel_text = str(sentinel_file) if sentinel_file is not None else ""
    hook_code = (
        "import importlib.abc, importlib.machinery, os, sys\n"
        f"_TARGET = {module_name!r}\n"
        f"_ORIGIN = {origin_path!r}\n"
        "_ORIGIN_REAL = os.path.realpath(_ORIGIN)\n"
        f"_PAYLOAD = {str(payload_file)!r}\n"
        f"_IS_PACKAGE = {is_package!r}\n"
        f"_PACKAGE_DIR = {package_dir!r}\n"
        f"_SENTINEL = {sentinel_text!r}\n"
        "class _MutantLoader(importlib.abc.SourceLoader):\n"
        "    def get_filename(self, fullname): return _ORIGIN\n"
        "    def get_data(self, path):\n"
        "        if os.path.realpath(path) == _ORIGIN_REAL:\n"
        "            if _SENTINEL:\n"
        "                with open(_SENTINEL, 'w', encoding='utf-8') as _sh: _sh.write('activated')\n"
        "            target_path = _PAYLOAD\n"
        "        else:\n"
        "            target_path = path\n"
        "        with open(target_path, 'rb') as handle: return handle.read()\n"
        "class _MutantFinder(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if fullname == _TARGET:\n"
        "            spec = importlib.machinery.ModuleSpec(fullname, _MutantLoader(), origin=_ORIGIN, is_package=_IS_PACKAGE)\n"
        "            spec.has_location = True\n"
        "            if _IS_PACKAGE:\n"
        "                spec.submodule_search_locations = [_PACKAGE_DIR]\n"
        "            return spec\n"
        "        return None\n"
        "sys.meta_path.insert(0, _MutantFinder())\n"
    )
    hook_path.write_text(hook_code, encoding="utf-8")


class MetaPathImportSandbox:
    """In-memory import-hook sandbox preserving accurate __file__ resolution for LSP parity (D-1)."""

    def __init__(self, repo_root: Path) -> None:
        self._repo_root = repo_root.resolve()

    def _run_with_source(
        self,
        target_rel: Path,
        source_text: str,
        python_executable: str,
        test_command: Sequence[str],
        timeout_seconds: float,
        *,
        cancel_event: CancellationToken | None = None,
        require_activation: bool = False,
    ) -> ProcessExecutionResult:
        validate_metapath_test_command(test_command)
        confined_target = _validate_sandbox_target(self._repo_root, target_rel)
        module_name = _path_to_dotted_module(target_rel)
        is_package = target_rel.name == "__init__.py"
        origin_path = str(confined_target)
        package_dir = str(confined_target.parent)
        with tempfile.TemporaryDirectory(prefix="mut_metapath_") as hook_dir_name:
            hook_dir = Path(hook_dir_name)
            payload_file = hook_dir / "mutant_source.py"
            payload_file.write_text(source_text, encoding="utf-8")
            sentinel_file = (hook_dir / _HOOK_SENTINEL_FILENAME) if require_activation else None
            _write_sitecustomize_hook(
                hook_dir / "sitecustomize.py",
                module_name,
                origin_path,
                payload_file,
                is_package=is_package,
                package_dir=package_dir,
                sentinel_file=sentinel_file,
            )
            env = dict(os.environ)
            existing_pypath = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{hook_dir}{os.pathsep}{self._repo_root}" + (
                f"{os.pathsep}{existing_pypath}" if existing_pypath else ""
            )
            execution = run_isolated_command(
                [python_executable, *test_command],
                cwd=self._repo_root,
                timeout_seconds=timeout_seconds,
                env=env,
                cancel_event=cancel_event,
            )
            if (
                require_activation
                and sentinel_file is not None
                and execution.exit_code == 0
                and not execution.cancelled
                and not execution.timed_out
                and not sentinel_file.is_file()
            ):
                raise RuntimeError(
                    f"MetaPathImportSandbox hook did not intercept target module {module_name!r}; "
                    "interpreter may have ignored PYTHONPATH/sitecustomize or target was not imported"
                )
            return execution

    def verify_baseline(
        self,
        target_rel: Path,
        python_executable: str,
        test_command: Sequence[str],
        timeout_seconds: float,
        *,
        cancel_event: CancellationToken | None = None,
    ) -> ProcessExecutionResult:
        """Verify unmodified source passes AND is intercepted by the MetaPath import hook."""
        validate_metapath_test_command(test_command)
        confined_target = _validate_sandbox_target(self._repo_root, target_rel)
        original_source = confined_target.read_text(encoding="utf-8")
        return self._run_with_source(
            target_rel,
            original_source,
            python_executable,
            test_command,
            timeout_seconds,
            cancel_event=cancel_event,
            require_activation=True,
        )

    def execute_mutant(
        self,
        candidate: MutantCandidate,
        python_executable: str,
        test_command: Sequence[str],
        timeout_seconds: float,
        *,
        cancel_event: CancellationToken | None = None,
    ) -> MutantOutcome:
        execution = self._run_with_source(
            Path(candidate.file_path),
            candidate.mutated_source,
            python_executable,
            test_command,
            timeout_seconds,
            cancel_event=cancel_event,
        )
        return outcome_from_execution(candidate, execution)


# ======== 노트 ========
# 1 ShadowCopySandbox 전 일반 파일 픽스처 보존 복사
#   설명: 확장자 화이트리스트 대신 제외 목록·*.bak·10MiB 상한으로 .yaml/.yml/.sql/.csv 등 테스트 픽스처를 누락 없이 복사한다.
#   관련: quality_gates/mutation_sandboxes.py, tests/test_quality_gates_mutation.py, 만들면서 배우는 클린아키텍처
#   개념: 격리 샌드박스 · 픽스처 동치성
# 2 MetaPathImportSandbox __file__ 원위치 보존(LSP 동치성)
#   설명: _MutantLoader.get_filename이 원본 _ORIGIN을 반환하고 get_data만 _PAYLOAD로 치환해 __file__ 상대 경로 계약을 ShadowCopySandbox와 동치 유지한다.
#   관련: 클린 소프트웨어(LSP), Python importlib Docs (https://docs.python.org/3/library/importlib.html), tests/test_quality_gates_mutation.py
#   개념: 리스코프 치환 원칙(LSP) · MetaPath 임포트 훅
