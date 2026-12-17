# ---
# title: cli-audit-probe
# description: 바운드 스트리밍/PTY/프로세스 트리 정리 서브프로세스 프로버(SubprocessProber — ProcessProber Driven Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 run_probe의 무제한 communicate()는 대용량 출력 OOM, 고아 프로세스 누수, 극대 타임아웃
#   OverflowError, TTY 전용 색상 누출 미탐을 유발했고, build_probe_env()가 전체 os.environ을 그대로 복제해
#   비신뢰 바이너리에 시크릿(*_TOKEN/*_KEY)과 실행 훅(BASH_ENV/LD_PRELOAD/PYTHONPATH)을 누출했다(CWE-526/CWE-427).
#   최소 안전 화이트리스트 환경과 바운드 스트리밍 ProcessProber 어댑터로 격리한다.
#   참고 도서: 만들면서 배우는 클린아키텍처(Driven Adapter), 클린 소프트웨어(DIP · SRP),
#   실용주의 프로그래머(최소 권한 · 격리), 데이터 중심 어플리케이션 설계(Ch.8 타임아웃 · 프로세스 격리),
#   리팩터링 2판(Change Function Declaration · Replace Primitive with Object), Efficient Linux at the Command Line(PTY · killpg).
#   참고 표준: MITRE CWE-526 (https://cwe.mitre.org/data/definitions/526.html), MITRE CWE-427 (https://cwe.mitre.org/data/definitions/427.html),
#   NIST SP 800-218 SSDF v1.1 (PW.1/PW.2), POSIX.1-2024 Signal Cancellation, CPython bpo-25942, CWE-367, ISO/IEC 25010:2023.
# [동작] 입력: ProbeRequest 및 선택적 읽기 전용 CancellationToken →
#   처리: 최소 안전 화이트리스트 기반 프로브 환경 구성(시크릿·실행 훅·호스트 색상 변수 제거), selectors 논블로킹 바운드 스트리밍 +
#   50ms 취소 폴링, macOS 안전 PTY 수명 관리, 공유 커널 terminate_process_tree 기반 SIGTERM→SIGKILL 정리 →
#   출력: ProbeOutcome 불변 값 객체
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_core.py, tests/test_concurrency_and_signals.py,
#   tests/test_fault_injection.py(50MB/10MB OOM 폭탄, macOS PTY 드레인, stdio 닫힘 후 즉시 취소,
#   SIGINT/SIGTERM 카오스, PTY fd 누수 방지, 이중 파이프 교착) 통과.
# [한계] POSIX 환경(macOS/Linux)의 pty/termios/killpg를 우선 사용하며 비-POSIX 환경에서는 PIPE/단일 프로세스 종료로 폴백한다.

"""Bounded streaming, PTY-capable, cancellable POSIX subprocess prober for cli_audit."""

from __future__ import annotations

import errno
import math
import os
import selectors
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from cli_audit.models import (
    DEFAULT_MAX_OUTPUT_BYTES,
    MAX_PROBE_TIMEOUT_SECONDS,
    CancellationToken,
    ProbeOutcome,
    ProbeRequest,
)
from cli_audit.sanitize import IncrementalEscapeScanner, has_unhandled_crash_signature
from cli_runtime import terminate_process_tree

try:
    import pty
    import termios
except ImportError:  # pragma: no cover - non-POSIX fallback
    pty = None  # type: ignore[assignment]
    termios = None  # type: ignore[assignment]

_HOST_COLOR_ENV_VARS = frozenset(
    {
        "FORCE_COLOR",
        "CLICOLOR",
        "CLICOLOR_FORCE",
        "COLORTERM",
        "ANSICON",
        "PYTHON_COLORS",
        "PY_COLORS",
        "RICH_FORCE_TERMINAL",
        "CARGO_TERM_COLOR",
    }
)
_SAFE_PROBE_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LANGUAGE",
        "TZ",
        "TMPDIR",
        "TMP",
        "TEMP",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "LC_ALL",
        "LC_CTYPE",
        "LC_COLLATE",
        "LC_MESSAGES",
        "LC_MONETARY",
        "LC_NUMERIC",
        "LC_TIME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_DATA_DIRS",
        "XDG_CONFIG_DIRS",
    }
)
_READ_CHUNK_BYTES = 65536
_CANCEL_POLL_SLICE_SECONDS = 0.05
_CRASH_FAST_HINTS = (b"Traceback", b"panicked at ", b"goroutine ")
_CRASH_OVERLAP_BYTES = 1024


class _SpawnedProbe:
    """Tracks live process and owned PTY descriptors so each fd is closed at most once."""

    __slots__ = ("master_fds", "process", "slave_fds", "stderr_fd", "stdout_fd")

    def __init__(
        self,
        process: subprocess.Popen[bytes],
        stdout_fd: int | None,
        stderr_fd: int,
        master_fds: list[int],
        slave_fds: list[int],
    ) -> None:
        self.process = process
        self.stdout_fd = stdout_fd
        self.stderr_fd = stderr_fd
        self.master_fds = master_fds
        self.slave_fds = slave_fds


@dataclass(frozen=True)
class _PtyAllocation:
    """Structured PTY/PIPE target allocation eliminating 5-tuple Connascence of Position."""

    use_pty: bool
    stdout_target: int
    stderr_target: int
    master_fds: list[int]
    slave_fds: list[int]


@dataclass(frozen=True)
class _DrainOutcome:
    """Structured stream-drain result eliminating adjacent boolean tuple CoP."""

    stdout: _StreamAccumulator
    stderr: _StreamAccumulator
    timed_out: bool
    cancelled: bool


@dataclass(frozen=True)
class _ExitWaitResult:
    """Structured exit-wait result distinguishing clean exit, timeout, and cancellation."""

    exit_code: int | None
    timed_out: bool
    cancelled: bool


def format_timeout_seconds(timeout_seconds: float) -> str:
    """Format timeout seconds without IEEE-754 banker's rounding distortion."""
    if timeout_seconds >= 0.1 and abs(timeout_seconds - round(timeout_seconds, 1)) < 1e-9:
        return f"{timeout_seconds:.1f}s"
    return f"{timeout_seconds:g}s"


def build_probe_env(  # ---- 1
    disable_color: bool,
    base_env: Mapping[str, str] | None = None,
    *,
    pass_env: Sequence[str] = (),
) -> dict[str, str]:
    """Construct a minimal allowlisted, secret- and hook-isolated environment (CWE-526/427)."""
    source_env = os.environ if base_env is None else base_env
    allowed_keys = _SAFE_PROBE_ENV_KEYS | {
        name for name in pass_env if name and name not in _HOST_COLOR_ENV_VARS and name != "NO_COLOR"
    }
    probe_env = {key: value for key, value in source_env.items() if key in allowed_keys}
    probe_env["TERM"] = "xterm-256color"
    probe_env["PAGER"] = "cat"
    probe_env["GIT_PAGER"] = "cat"
    probe_env["MANPAGER"] = "cat"
    probe_env["GIT_TERMINAL_PROMPT"] = "0"
    if disable_color:
        probe_env["NO_COLOR"] = "1"
    return probe_env


class _StreamAccumulator:
    """Bounded byte accumulator that scans overflow chunks for escapes and crashes."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max(1, max_bytes)
        self.captured = bytearray()
        self.truncated = False
        self.raw_escape_count = 0
        self.crash_detected = False
        self._escape_scanner = IncrementalEscapeScanner()
        self._tail_overlap = b""

    def feed(self, chunk: bytes) -> None:
        """Append chunk up to max_bytes while scanning all bytes for escapes and crashes."""
        if not chunk:
            return
        remaining_capacity = self.max_bytes - len(self.captured)
        if remaining_capacity > 0:
            self.captured.extend(chunk[:remaining_capacity])
        if len(chunk) > remaining_capacity:
            self.truncated = True
        self.raw_escape_count += self._escape_scanner.feed(chunk)
        if not self.crash_detected:
            scan_window = self._tail_overlap + chunk
            has_hint = any(hint in scan_window for hint in _CRASH_FAST_HINTS)
            if has_hint and has_unhandled_crash_signature(
                scan_window.decode("utf-8", errors="replace"),
            ):
                self.crash_detected = True
            if len(scan_window) > _CRASH_OVERLAP_BYTES:
                preceding_byte = scan_window[len(scan_window) - _CRASH_OVERLAP_BYTES - 1]
                sentinel = b"\n" if preceding_byte == 0x0A else b" "
                self._tail_overlap = sentinel + scan_window[-_CRASH_OVERLAP_BYTES:]
            else:
                self._tail_overlap = scan_window

    def finish(self) -> None:
        """Finalize incremental escape scanning at EOF."""
        self.raw_escape_count += self._escape_scanner.finish()

    def decode_text(self) -> str:
        """Decode captured prefix bytes as UTF-8 with replacement characters."""
        return bytes(self.captured).decode("utf-8", errors="replace")


def _open_raw_pty() -> tuple[int, int]:  # ---- 2
    """Allocate a non-echoing POSIX PTY pair without newline mangling for CLI-03 probing."""
    if pty is None:
        raise OSError("PTY is unavailable on this platform")
    master_fd, slave_fd = pty.openpty()
    if termios is not None:
        try:
            attributes = termios.tcgetattr(slave_fd)
            attributes[1] &= ~termios.ONLCR
            attributes[3] &= ~termios.ECHO
            termios.tcsetattr(slave_fd, termios.TCSANOW, attributes)
        except OSError:
            pass
    return master_fd, slave_fd


def _close_fd_safely(file_descriptor: int | None) -> None:
    if file_descriptor is None or file_descriptor < 0:
        return
    try:
        os.close(file_descriptor)
    except OSError:
        pass


def _close_fd_list(file_descriptors: list[int]) -> None:
    while file_descriptors:
        _close_fd_safely(file_descriptors.pop())


def _describe_spawn_error(executable: str, spawn_error: OSError) -> str:
    if spawn_error.errno == errno.ENOEXEC:
        return f"Failed to execute command: invalid executable format (ENOEXEC): {spawn_error}"
    if spawn_error.errno == errno.ENOENT and os.path.exists(executable):
        return (
            "Failed to execute command: broken shebang interpreter or missing loader: "
            f"{spawn_error}"
        )
    return f"Failed to execute command: {spawn_error}"


def _poll_ready_streams(selector: selectors.BaseSelector, poll_timeout: float) -> None:
    ready_events = selector.select(timeout=poll_timeout)
    for selection_key, _ in ready_events:
        stream_fd = selection_key.fileobj
        if isinstance(stream_fd, int) and not _read_once(stream_fd, selection_key.data):
            selector.unregister(stream_fd)


def _drain_available_now(selector: selectors.BaseSelector) -> None:
    while selector.get_map():
        ready_events = selector.select(timeout=0.0)
        if not ready_events:
            break
        for selection_key, _ in ready_events:
            stream_fd = selection_key.fileobj
            if isinstance(stream_fd, int) and not _read_once(stream_fd, selection_key.data):
                selector.unregister(stream_fd)


def _drain_stream_fds(  # ---- 3
    spawned: _SpawnedProbe,
    deadline: float,
    max_output_bytes: int,
    cancel_event: CancellationToken | None = None,
) -> _DrainOutcome:
    """Read stdout/stderr concurrently keeping PTY slaves open until child exit drain."""
    stdout_accumulator = _StreamAccumulator(max_output_bytes)
    stderr_accumulator = _StreamAccumulator(max_output_bytes)
    stream_map: dict[int, _StreamAccumulator] = {spawned.stderr_fd: stderr_accumulator}
    if spawned.stdout_fd is not None:
        stream_map[spawned.stdout_fd] = stdout_accumulator
    selector = selectors.DefaultSelector()
    try:
        for stream_fd, accumulator in stream_map.items():
            os.set_blocking(stream_fd, False)
            selector.register(stream_fd, selectors.EVENT_READ, accumulator)
        return _run_drain_loop(
            selector,
            spawned,
            stdout_accumulator,
            stderr_accumulator,
            deadline,
            cancel_event,
        )
    finally:
        selector.close()


def _run_drain_loop(
    selector: selectors.BaseSelector,
    spawned: _SpawnedProbe,
    stdout_accumulator: _StreamAccumulator,
    stderr_accumulator: _StreamAccumulator,
    deadline: float,
    cancel_event: CancellationToken | None,
) -> _DrainOutcome:
    while selector.get_map():
        if cancel_event is not None and cancel_event.is_set():
            stdout_accumulator.finish()
            stderr_accumulator.finish()
            return _DrainOutcome(
                stdout=stdout_accumulator,
                stderr=stderr_accumulator,
                timed_out=False,
                cancelled=True,
            )
        remaining_seconds = deadline - time.monotonic()
        if remaining_seconds <= 0:
            stdout_accumulator.finish()
            stderr_accumulator.finish()
            return _DrainOutcome(
                stdout=stdout_accumulator,
                stderr=stderr_accumulator,
                timed_out=True,
                cancelled=False,
            )
        poll_slice = 0.005 if spawned.slave_fds else _CANCEL_POLL_SLICE_SECONDS
        _poll_ready_streams(selector, min(remaining_seconds, poll_slice))
        if spawned.slave_fds and spawned.process.poll() is not None:
            _drain_available_now(selector)
            _close_fd_list(spawned.slave_fds)
    stdout_accumulator.finish()
    stderr_accumulator.finish()
    return _DrainOutcome(
        stdout=stdout_accumulator,
        stderr=stderr_accumulator,
        timed_out=False,
        cancelled=False,
    )


def _read_once(stream_fd: int, accumulator: _StreamAccumulator) -> bool:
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
    accumulator.feed(chunk)
    return True


def _validate_probe_request(request: ProbeRequest) -> str | None:
    if (
        not math.isfinite(request.timeout_seconds)
        or request.timeout_seconds <= 0
        or request.timeout_seconds > MAX_PROBE_TIMEOUT_SECONDS
    ):
        return f"Invalid timeout value: {request.timeout_seconds}"
    command = [request.executable, *request.probe_arguments]
    if any("\x00" in command_arg for command_arg in command):
        return "Failed to execute command: argument contains NUL byte"
    return None


def _allocate_pty_targets(use_pty: bool) -> _PtyAllocation:
    master_fds: list[int] = []
    slave_fds: list[int] = []
    if not use_pty:
        return _PtyAllocation(False, subprocess.PIPE, subprocess.PIPE, master_fds, slave_fds)
    try:
        stdout_master_fd, stdout_slave_fd = _open_raw_pty()
        master_fds.append(stdout_master_fd)
        slave_fds.append(stdout_slave_fd)
        stderr_master_fd, stderr_slave_fd = _open_raw_pty()
        master_fds.append(stderr_master_fd)
        slave_fds.append(stderr_slave_fd)
        return _PtyAllocation(True, stdout_slave_fd, stderr_slave_fd, master_fds, slave_fds)
    except OSError:
        _close_fd_list(master_fds)
        _close_fd_list(slave_fds)
        return _PtyAllocation(False, subprocess.PIPE, subprocess.PIPE, [], [])


def _spawn_closed_stdout_process(
    command: list[str],
    probe_env: dict[str, str],
    use_process_group: bool,
) -> _SpawnedProbe:
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=write_fd,
            stderr=subprocess.PIPE,
            env=probe_env,
            start_new_session=use_process_group,
        )
    finally:
        os.close(write_fd)
    if process.stderr is None:
        raise OSError("Subprocess stderr pipe was not initialized")
    return _SpawnedProbe(process, None, process.stderr.fileno(), [], [])


def _spawn_probe_process(
    request: ProbeRequest,
    use_process_group: bool,
) -> _SpawnedProbe:
    command = [request.executable, *request.probe_arguments]
    probe_env = build_probe_env(disable_color=request.disable_color, base_env=request.base_env)
    if request.close_stdout and os.name == "posix":
        return _spawn_closed_stdout_process(command, probe_env, use_process_group)
    want_pty = request.use_pty and os.name == "posix" and pty is not None
    allocation = _allocate_pty_targets(want_pty)
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=allocation.stdout_target,
            stderr=allocation.stderr_target,
            env=probe_env,
            start_new_session=use_process_group,
        )
    except BaseException:
        _close_fd_list(allocation.master_fds)
        _close_fd_list(allocation.slave_fds)
        raise
    if allocation.use_pty:
        return _SpawnedProbe(
            process,
            allocation.master_fds[0],
            allocation.master_fds[1],
            allocation.master_fds,
            allocation.slave_fds,
        )
    if process.stdout is None or process.stderr is None:
        raise OSError("Subprocess pipes were not initialized")
    return _SpawnedProbe(process, process.stdout.fileno(), process.stderr.fileno(), [], [])


def _cleanup_probe_resources(
    spawned: _SpawnedProbe,
    use_process_group: bool,
    terminate: bool,
) -> None:
    process = spawned.process
    if terminate:
        terminate_process_tree(process, use_process_group)
    _close_fd_list(spawned.slave_fds)
    _close_fd_list(spawned.master_fds)
    for pipe in (process.stdout, process.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass
    try:
        process.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        terminate_process_tree(process, use_process_group)
        try:
            process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass


def _wait_for_exit(  # ---- 4
    spawned: _SpawnedProbe,
    deadline: float,
    use_process_group: bool,
    cancel_event: CancellationToken | None,
) -> _ExitWaitResult:
    """Wait for process exit after stdio EOF while polling cancel_event every 50ms."""
    wait_deadline = max(deadline, time.monotonic() + _CANCEL_POLL_SLICE_SECONDS)
    while True:
        if cancel_event is not None and cancel_event.is_set():
            _cleanup_probe_resources(spawned, use_process_group, terminate=True)
            return _ExitWaitResult(exit_code=None, timed_out=False, cancelled=True)
        polled = spawned.process.poll()
        if polled is not None:
            return _ExitWaitResult(exit_code=polled, timed_out=False, cancelled=False)
        remaining = wait_deadline - time.monotonic()
        if remaining <= 0:
            _cleanup_probe_resources(spawned, use_process_group, terminate=True)
            return _ExitWaitResult(exit_code=None, timed_out=True, cancelled=False)
        try:
            exit_code = spawned.process.wait(timeout=min(_CANCEL_POLL_SLICE_SECONDS, remaining))
            return _ExitWaitResult(exit_code=exit_code, timed_out=False, cancelled=False)
        except subprocess.TimeoutExpired:
            continue


class SubprocessProber:
    """Bounded, signal-safe, cancellable, PTY-capable POSIX subprocess prober."""

    def __init__(self, cancel_event: CancellationToken | None = None) -> None:
        self._cancel_event = cancel_event

    def probe(
        self,
        request: ProbeRequest,
        cancel_event: CancellationToken | None = None,
    ) -> ProbeOutcome:
        """Spawn and drain a bounded subprocess probe honoring timeout and cancellation."""
        active_cancel = cancel_event if cancel_event is not None else self._cancel_event
        if active_cancel is not None and active_cancel.is_set():
            return ProbeOutcome(None, "", "", "Probe cancelled")
        validation_error = _validate_probe_request(request)
        if validation_error is not None:
            return ProbeOutcome(None, "", "", validation_error)
        use_process_group = os.name == "posix"
        try:
            spawned = _spawn_probe_process(request, use_process_group)
        except OSError as spawn_error:
            detail = _describe_spawn_error(request.executable, spawn_error)
            return ProbeOutcome(None, "", "", detail)
        except ValueError as value_error:
            return ProbeOutcome(None, "", "", f"Failed to execute command: {value_error}")
        return self._collect_process_outcome(spawned, request, use_process_group, active_cancel)

    def _collect_process_outcome(
        self,
        spawned: _SpawnedProbe,
        request: ProbeRequest,
        use_process_group: bool,
        cancel_event: CancellationToken | None,
    ) -> ProbeOutcome:
        deadline = time.monotonic() + request.timeout_seconds
        max_bytes = (
            request.max_output_bytes if request.max_output_bytes > 0 else DEFAULT_MAX_OUTPUT_BYTES
        )
        try:
            drain = _drain_stream_fds(spawned, deadline, max_bytes, cancel_event=cancel_event)
            if drain.cancelled:
                _cleanup_probe_resources(spawned, use_process_group, terminate=True)
                return ProbeOutcome(None, "", "", "Probe cancelled")
            if drain.timed_out:
                _cleanup_probe_resources(spawned, use_process_group, terminate=True)
                formatted = format_timeout_seconds(request.timeout_seconds)
                timeout_detail = f"Timed out after {formatted} (possible interactive hang)"
                return ProbeOutcome(None, "", "", timeout_detail)
            wait_result = _wait_for_exit(spawned, deadline, use_process_group, cancel_event)
            if wait_result.cancelled:
                return ProbeOutcome(None, "", "", "Probe cancelled")
            if wait_result.timed_out or wait_result.exit_code is None:
                formatted = format_timeout_seconds(request.timeout_seconds)
                timeout_detail = f"Timed out after {formatted} (possible interactive hang)"
                return ProbeOutcome(None, "", "", timeout_detail)
            _cleanup_probe_resources(spawned, use_process_group, terminate=False)
            return ProbeOutcome(
                exit_code=wait_result.exit_code,
                stdout=drain.stdout.decode_text(),
                stderr=drain.stderr.decode_text(),
                error=None,
                truncated=drain.stdout.truncated or drain.stderr.truncated,
                raw_escape_count=drain.stdout.raw_escape_count + drain.stderr.raw_escape_count,
                streamed_crash_detected=drain.stdout.crash_detected or drain.stderr.crash_detected,
            )
        except OSError as io_error:
            _cleanup_probe_resources(spawned, use_process_group, terminate=True)
            return ProbeOutcome(None, "", "", f"Failed to execute command: {io_error}")
        except BaseException:
            _cleanup_probe_resources(spawned, use_process_group, terminate=True)
            raise


# ======== 노트 ========
# 1 최소 안전 화이트리스트 프로브 환경 격리
#   설명: ambient os.environ 전체 복제 대신 표준 로캘/경로/임시디렉터리 화이트리스트만 전달해 시크릿(*_TOKEN/*_KEY)과 실행 훅(BASH_ENV/LD_PRELOAD/PYTHONPATH) 누출을 원천 차단한다.
#   관련: CWE-526, CWE-427, NIST SP 800-218 SSDF v1.1 (PW.1/PW.2), 실용주의 프로그래머, 데이터 중심 어플리케이션 설계
#   개념: 최소 권한 · 프로세스 환경 격리
# 2 POSIX PTY 할당으로 CLI-03 비-TTY 위양성 제거
#   설명: 비-PTY PIPE 실행 시 isatty()==False로 인해 TTY 전용 색상 누출을 놓치는 CLI-03 위양성을 실제 PTY 할당으로 제거한다.
#   관련: ECMA-48 5th Ed. §5.4, no-color.org (https://no-color.org/), Efficient Linux at the Command Line
#   개념: 의사 터미널(PTY) · 블랙박스 프로브
# 3 selectors 이중 스트림 논블로킹 바운드 드레인
#   설명: stdout/stderr를 selectors로 동시 드레인하고 PTY 슬레이브를 자식 종료 후 회수해 커널 파이프 교착과 OOM을 차단한다.
#   관련: 데이터 중심 어플리케이션 설계 Ch.8, CPython bpo-25942, POSIX.1-2024
#   개념: 바운드 스트리밍 · 교착 방지
# 4 stdio EOF 이후 50ms 취소 폴링 종료 대기
#   설명: 자식이 stdout/stderr를 먼저 닫은 뒤 대기해도 50ms 주기로 cancel_event를 확인해 즉시 프로세스 그룹을 회수한다.
#   관련: POSIX.1-2024 Signal Cancellation, cli_runtime.py, tests/test_concurrency_and_signals.py
#   개념: 협력적 취소 · 자원 회수
