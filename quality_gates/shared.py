# ---
# title: quality-gates-shared
# description: 공통 품질 게이트(mut-audit · arch-fitness · fault_harness) 설정·취소 가능 격리 실행·원자적 쓰기 모듈
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] quality_gates/shared.py의 run_isolated_command()는 무제한 stdout/stderr 버퍼링으로 OOM 위험(CWE-400)을
#   안고 있었고, load_gate_config()·atomic_write_text()는 경로 탈출(CWE-22)·심볼릭 링크 추적(CWE-59)·*.bak 격리 우회를
#   차단하지 않았다. 바운드 파이프 드레인, 단일 confine/quarantine 가드, cli_runtime 터미널 살균 위임으로 정비한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts(Ch.8 Shared Kernel), 클린 소프트웨어(ADP · SDP · SRP · DRY),
#   굳코드 배드코드(우회 불가능한 단일 강제 지점 · 방어적 경계 검증), 실용주의 프로그래머(Crash Early · DRY),
#   데이터 중심 어플리케이션 설계(Ch.8 타임아웃 · 자원 상한 · crash-safe 원자 쓰기), Code Complete 2(Ch.8 입력 검증).
#   참고 표준: OWASP ASVS v5.0 V5.2.5/V5.3.2, MITRE CWE-22/CWE-59/CWE-150/CWE-400, NIST SP 800-218 SSDF PW.5/PW.7,
#   POSIX.1-2024 Signal Cancellation, no-color.org, force-color.org, clig.dev, RFC 8259 §7-8.1.
# [동작] 입력: 실행 명령·작업 디렉터리·타임아웃·최대 출력 바이트·선택적 CancellationToken·저장소 루트·경로 →
#   처리: cli_runtime 위임 + 바운드 selectors 논블로킹 50ms 취소 폴링 격리 실행, resolve_confined_path/is_quarantined_bak_path
#   경계·심볼릭 링크·*.bak 검증, .quality-gates.json 스키마·경로 검증, 심볼릭 링크 거부 원자적 쓰기 →
#   출력: ProcessExecutionResult, GateConfig 불변 값 객체, 격리 경로 및 안전 종료 코드(0/1/2/130/143)
# [확인] tests/test_quality_gates_shared.py, tests/test_quality_gates_mutation.py(Mutation >= 85%),
#   tests/test_fault_injection.py, tests/test_concurrency_and_signals.py,
#   `arch-fitness.py --strict`, `cli-audit.py --strict mut-audit.py arch-fitness.py`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX killpg/start_new_session을 우선 사용하며 비-POSIX 환경에서는 단일 프로세스 종료로 폴백한다.

from __future__ import annotations

import errno
import json
import os
import selectors
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cli_runtime import (
    CancellationToken,
    SanitizingArgumentParser,
    apply_ansi_style,
    argv_requests_help,
    escape_c1_controls_for_json,
    extract_color_preference_from_argv,
    is_process_group_alive,
    run_cli_with_cancel_guards,
    run_cli_with_signal_guards,
    sanitize_terminal_text,
    should_colorize_stream,
)
from cli_runtime import (
    sanitize_surrogates as sanitize_utf8_surrogates,
)
from cli_runtime import (
    terminate_process_tree as terminate_subprocess_group,
)

QUALITY_GATES_VERSION = "0.1.0"
SCHEMA_VERSION = 1
DEFAULT_COMMAND_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_POLL_SLICE_SECONDS = 0.05
_READ_CHUNK_BYTES = 65536
_process_group_alive = is_process_group_alive


@dataclass(frozen=True)
class ProcessExecutionResult:
    """Immutable outcome of running an isolated subprocess command."""

    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    error: str | None = None
    cancelled: bool = False
    truncated: bool = False


@dataclass(frozen=True)
class GateConfig:
    """Declarative repository configuration loaded from .quality-gates.json."""

    target_python: str = "auto"
    source_paths: tuple[str, ...] = ()
    test_command: tuple[str, ...] = ("-B", "-m", "unittest", "discover", "-s", "tests", "-f")
    exclude_globs: tuple[str, ...] = (".git/**", ".venv/**", "__pycache__/**", "*.bak")
    baseline_path: str | None = None


@dataclass(frozen=True)
class _PipeDrainOutcome:
    stdout_bytes: bytes
    stderr_bytes: bytes
    timed_out: bool
    cancelled: bool
    truncated: bool = False


class _BoundedPipeBuffer:
    """Bounded byte accumulator draining child pipes without deadlock beyond max_bytes."""

    __slots__ = ("captured", "max_bytes", "truncated")

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max(1, max_bytes)
        self.captured = bytearray()
        self.truncated = False

    def feed(self, chunk: bytes) -> None:
        remaining = self.max_bytes - len(self.captured)
        if remaining > 0:
            self.captured.extend(chunk[:remaining])
        if len(chunk) > remaining:
            self.truncated = True


def is_quarantined_bak_path(path: Path | str) -> bool:  # ---- 1
    """Return True when any raw or resolved path component ends with '.bak' (case-insensitive)."""
    candidate = Path(path)
    if any(part.lower().endswith(".bak") for part in candidate.parts):
        return True
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    return any(part.lower().endswith(".bak") for part in resolved.parts)


def _extract_relative_candidate(repo_root: Path, resolved_root: Path, candidate: Path) -> Path:
    if not candidate.is_absolute():
        return candidate
    for root_candidate in (resolved_root, repo_root.absolute()):
        try:
            return candidate.relative_to(root_candidate)
        except ValueError:
            continue
    current = candidate
    trailing_parts: list[str] = []
    while True:
        try:
            if current.resolve() == resolved_root:
                return Path(*reversed(trailing_parts))
        except OSError:
            pass
        if current == current.parent:
            break
        trailing_parts.append(current.name)
        current = current.parent
    raise ValueError(f"Path escapes repository root {resolved_root}: {candidate}")


def resolve_confined_path(
    repo_root: Path,
    raw_path: Path | str,
    *,
    reject_symlinks: bool = True,
) -> Path:
    """Resolve raw_path strictly within repo_root, rejecting NUL bytes, traversal, and symlinks."""
    raw_text = str(raw_path)
    if not raw_text or "\x00" in raw_text:
        raise ValueError(f"Invalid empty or NUL-containing path: {raw_text!r}")
    resolved_root = repo_root.resolve()
    relative = _extract_relative_candidate(repo_root, resolved_root, Path(raw_text))
    current = resolved_root
    for part in relative.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if current == resolved_root:
                raise ValueError(f"Path escapes repository root {resolved_root}: {raw_text!r}")
            current = current.parent
            continue
        current = current / part
        if reject_symlinks and current.is_symlink():
            raise ValueError(f"Symlink component is disallowed in path: {raw_text!r}")
    final_resolved = current.resolve()
    try:
        final_resolved.relative_to(resolved_root)
    except ValueError as escape_error:
        raise ValueError(f"Path escapes repository root {resolved_root}: {raw_text!r}") from escape_error
    return final_resolved


def _close_process_pipes(process: subprocess.Popen[Any]) -> None:
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _reap_process(process: subprocess.Popen[Any], use_process_group: bool) -> None:
    terminate_subprocess_group(process, use_process_group)
    _close_process_pipes(process)
    try:
        process.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def _read_pipe_chunk(stream_fd: int, buffer: _BoundedPipeBuffer) -> bool:
    try:
        chunk = os.read(stream_fd, _READ_CHUNK_BYTES)
    except BlockingIOError:
        return True
    except OSError as read_error:
        if read_error.errno in (errno.EIO, errno.EBADF):
            return False
        raise
    if not chunk:
        return False
    buffer.feed(chunk)
    return True


def _poll_pipe_selector(selector: selectors.BaseSelector, timeout_seconds: float) -> None:
    for key, _ in selector.select(timeout=timeout_seconds):
        fd_obj = key.fileobj
        if isinstance(fd_obj, int) and not _read_pipe_chunk(fd_obj, key.data):
            selector.unregister(fd_obj)


def _drain_process_pipes(
    process: subprocess.Popen[bytes],
    deadline: float,
    cancel_event: CancellationToken | None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> _PipeDrainOutcome:
    if process.stdout is None or process.stderr is None:
        return _PipeDrainOutcome(b"", b"", False, False, False)
    stdout_buffer = _BoundedPipeBuffer(max_output_bytes)
    stderr_buffer = _BoundedPipeBuffer(max_output_bytes)
    stdout_fd = process.stdout.fileno()
    stderr_fd = process.stderr.fileno()
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(stdout_fd, False)
        os.set_blocking(stderr_fd, False)
        selector.register(stdout_fd, selectors.EVENT_READ, stdout_buffer)
        selector.register(stderr_fd, selectors.EVENT_READ, stderr_buffer)
        while selector.get_map():
            if cancel_event is not None and cancel_event.is_set():
                return _PipeDrainOutcome(
                    bytes(stdout_buffer.captured),
                    bytes(stderr_buffer.captured),
                    False,
                    True,
                    stdout_buffer.truncated or stderr_buffer.truncated,
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _PipeDrainOutcome(
                    bytes(stdout_buffer.captured),
                    bytes(stderr_buffer.captured),
                    True,
                    False,
                    stdout_buffer.truncated or stderr_buffer.truncated,
                )
            _poll_pipe_selector(selector, min(_POLL_SLICE_SECONDS, remaining))
        return _PipeDrainOutcome(
            bytes(stdout_buffer.captured),
            bytes(stderr_buffer.captured),
            False,
            False,
            stdout_buffer.truncated or stderr_buffer.truncated,
        )
    finally:
        selector.close()


def _wait_process_interruptibly(
    process: subprocess.Popen[bytes],
    deadline: float,
    cancel_event: CancellationToken | None,
) -> tuple[int | None, bool, bool]:
    wait_deadline = max(deadline, time.monotonic() + _POLL_SLICE_SECONDS)
    while True:
        if cancel_event is not None and cancel_event.is_set():
            return None, False, True
        polled = process.poll()
        if polled is not None:
            return polled, False, False
        remaining = wait_deadline - time.monotonic()
        if remaining <= 0:
            return None, True, False
        try:
            return process.wait(timeout=min(_POLL_SLICE_SECONDS, remaining)), False, False
        except subprocess.TimeoutExpired:
            continue


def run_isolated_command(  # ---- 2
    command: Sequence[str],
    *,
    cwd: Path,
    timeout_seconds: float = DEFAULT_COMMAND_TIMEOUT_SECONDS,
    env: Mapping[str, str] | None = None,
    cancel_event: CancellationToken | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> ProcessExecutionResult:
    """Execute a subprocess in an isolated session with timeout, cancellation, and bounded I/O."""
    start_time = time.monotonic()
    if cancel_event is not None and cancel_event.is_set():
        return ProcessExecutionResult(None, "", "", False, 0.0, "Cancelled", cancelled=True)
    effective_env = dict(os.environ if env is None else env)
    effective_env["PYTHONDONTWRITEBYTECODE"] = "1"
    effective_env["NO_COLOR"] = "1"
    effective_env.setdefault("LC_ALL", "C.UTF-8")
    use_process_group = os.name == "posix"
    try:
        process = subprocess.Popen(
            list(command),
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=effective_env,
            start_new_session=use_process_group,
        )
    except (OSError, ValueError) as spawn_error:
        return ProcessExecutionResult(None, "", "", False, time.monotonic() - start_time, str(spawn_error))

    deadline = start_time + timeout_seconds
    cap_bytes = max_output_bytes if max_output_bytes > 0 else DEFAULT_MAX_OUTPUT_BYTES
    try:
        drain = _drain_process_pipes(process, deadline, cancel_event, max_output_bytes=cap_bytes)
        if drain.cancelled:
            _reap_process(process, use_process_group)
            return ProcessExecutionResult(None, "", "", False, time.monotonic() - start_time, "Cancelled", cancelled=True)
        if drain.timed_out:
            _reap_process(process, use_process_group)
            return ProcessExecutionResult(None, "", "", True, time.monotonic() - start_time, f"Timed out after {timeout_seconds:.2f}s")
        exit_code, timed_out, cancelled = _wait_process_interruptibly(process, deadline, cancel_event)
        if cancelled:
            _reap_process(process, use_process_group)
            return ProcessExecutionResult(None, "", "", False, time.monotonic() - start_time, "Cancelled", cancelled=True)
        if timed_out:
            _reap_process(process, use_process_group)
            return ProcessExecutionResult(None, "", "", True, time.monotonic() - start_time, f"Timed out after {timeout_seconds:.2f}s")
        _close_process_pipes(process)
        return ProcessExecutionResult(
            exit_code,
            drain.stdout_bytes.decode("utf-8", errors="replace"),
            drain.stderr_bytes.decode("utf-8", errors="replace"),
            False,
            time.monotonic() - start_time,
            None,
            truncated=drain.truncated,
        )
    except BaseException:
        _reap_process(process, use_process_group)
        raise


def resolve_target_python(repo_root: Path, requested: str = "auto") -> str:
    """Resolve the target repository Python interpreter honoring .venv and config (AE-M07)."""
    if requested != "auto":
        return requested
    config = load_gate_config(repo_root)
    if config.target_python != "auto":
        configured = Path(config.target_python)
        if not configured.is_absolute():
            configured = repo_root / configured
        if configured.exists():
            return str(configured)
        return config.target_python
    venv_python = repo_root / ".venv" / "bin" / "python"
    if venv_python.exists() and os.access(venv_python, os.X_OK):
        return str(venv_python)
    return sys.executable


def _parse_config_string_list(
    raw_data: Mapping[str, Any],
    field_name: str,
    default: tuple[str, ...],
    *,
    allow_empty: bool = True,
) -> tuple[str, ...]:
    if field_name not in raw_data or raw_data[field_name] is None:
        return default
    raw_value = raw_data[field_name]
    if not isinstance(raw_value, list) or not all(isinstance(item, str) for item in raw_value):
        raise ValueError(f".quality-gates.json field '{field_name}' must be a list of strings")
    if not allow_empty and not raw_value:
        raise ValueError(f".quality-gates.json field '{field_name}' must not be empty")
    return tuple(raw_value)


def _parse_optional_config_string(raw_data: Mapping[str, Any], field_name: str, default: str | None) -> str | None:
    if field_name not in raw_data or raw_data[field_name] is None:
        return default
    raw_value = raw_data[field_name]
    if not isinstance(raw_value, str):
        raise TypeError(f".quality-gates.json field '{field_name}' must be a string")
    return raw_value


def _validate_configured_repo_paths(
    repo_root: Path,
    source_paths: tuple[str, ...],
    baseline_path: str | None,
) -> None:
    for raw_source in source_paths:
        confined_source = resolve_confined_path(repo_root, raw_source, reject_symlinks=True)
        if is_quarantined_bak_path(raw_source) or is_quarantined_bak_path(confined_source):
            raise ValueError(f"Quarantined .bak path is disallowed in source_paths: {raw_source!r}")
    if baseline_path is not None:
        confined_baseline = resolve_confined_path(repo_root, baseline_path, reject_symlinks=True)
        if is_quarantined_bak_path(baseline_path) or is_quarantined_bak_path(confined_baseline):
            raise ValueError(f"Quarantined .bak path is disallowed in baseline_path: {baseline_path!r}")


def load_gate_config(repo_root: Path) -> GateConfig:
    """Load optional .quality-gates.json enforcing confinement, no symlinks, and .bak quarantine."""
    config_file = resolve_confined_path(repo_root, ".quality-gates.json", reject_symlinks=True)
    if not config_file.exists():
        return GateConfig()
    entry_stat = os.lstat(config_file)
    if not stat.S_ISREG(entry_stat.st_mode):
        raise ValueError(f"Gate config path is not a regular file: {config_file}")
    raw_data = json.loads(config_file.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise TypeError(".quality-gates.json root must be a JSON object")
    default_config = GateConfig()
    target_python = _parse_optional_config_string(raw_data, "python", default_config.target_python)
    baseline_path = _parse_optional_config_string(raw_data, "baseline_path", None) or None
    source_paths = _parse_config_string_list(raw_data, "source_paths", ())
    _validate_configured_repo_paths(repo_root, source_paths, baseline_path)
    raw_excludes = _parse_config_string_list(raw_data, "exclude_globs", default_config.exclude_globs)
    exclude_globs = raw_excludes if "*.bak" in raw_excludes else (*raw_excludes, "*.bak")
    return GateConfig(
        target_python=target_python or default_config.target_python,
        source_paths=source_paths,
        test_command=_parse_config_string_list(raw_data, "test_command", default_config.test_command, allow_empty=False),
        exclude_globs=exclude_globs,
        baseline_path=baseline_path,
    )


def atomic_write_text(  # ---- 3
    target_path: Path,
    content: str,
    *,
    allowed_root: Path | None = None,
) -> None:
    """Write text crash-safely via NamedTemporaryFile, fsync, and os.replace without symlink escape."""
    raw_text = str(target_path)
    if not raw_text or "\x00" in raw_text:
        raise ValueError(f"Invalid empty or NUL-containing path: {raw_text!r}")
    if allowed_root is not None:
        target_path = resolve_confined_path(allowed_root, target_path, reject_symlinks=True)
    elif target_path.is_symlink():
        raise ValueError(f"Refusing atomic write through symlink: {target_path}")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target_path.parent),
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            temp_file.write(content)
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(str(temp_path), str(target_path))
        temp_path = None
    finally:
        if temp_path is not None and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


__all__ = [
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
]


# ======== 노트 ========
# 1 단일 진실 *.bak 격리 및 저장소 경계 고정
#   설명: is_quarantined_bak_path와 resolve_confined_path를 모든 품질 게이트의 단일 강제 지점으로 두어 상위 *.bak 디렉터리, 심볼릭 링크, 사용자 정의 exclude_globs를 통한 격리 우회를 원천 차단한다.
#   관련: OWASP ASVS v5.0 V5.2.5/V5.3.2, CWE-22, CWE-59, 굳코드 배드코드, 실용주의 프로그래머(DRY)
#   개념: 단일 강제 지점 · 경로 격리 · 문맥 격리
# 2 50ms 논블로킹 취소 폴링 + 바운드 파이프 격리 실행
#   설명: selectors 논블로킹 50ms 취소 폴링으로 SIGTERM/SIGINT 회수를 보장하고, _BoundedPipeBuffer로 4MiB 상한을 넘겨도 파이프를 계속 드레인해 교착과 OOM(CWE-400)을 동시에 차단한다.
#   관련: POSIX.1-2024 Signal Cancellation, CWE-400, cli_runtime.py, 데이터 중심 어플리케이션 설계 Ch.8
#   개념: 논블로킹 I/O · 바운드 스트리밍 · 프로세스 그룹 회수
# 3 크래시 안전 + 심볼릭 링크 거부 원자적 파일 쓰기
#   설명: NamedTemporaryFile + flush + fsync + os.replace 전 allowed_root 격리 및 심볼릭 링크 검사를 강제해 경로 탈출(CWE-22)과 심볼릭 링크 덮어쓰기(CWE-59)를 차단한다.
#   관련: 데이터 중심 어플리케이션 설계 Ch.8, OWASP ASVS v5.0 V5.2.5/V5.3.2, CWE-22, CWE-59
#   개념: 원자적 교체 · 심볼릭 링크 방어
