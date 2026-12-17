# ---
# title: cli-runtime
# description: cli_audit 및 quality_gates 공통 무의존성 CLI 런타임 커널(취소 토큰 · 색상 정책 · ECMA-48 터미널 살균 · 살균 파서 · 프로세스 그룹 회수 · 시그널 가드)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] cli_audit/*와 quality_gates/* 사이에 프로세스 그룹 회수, 시그널 가드, 색상 정책, argv 사전 스캔,
#   ECMA-48/VT500 터미널 이스케이프·BiDi·U+2028/U+2029·단독 서로게이트 살균 및 argparse 오류 살균이 중복·누락되어
#   CWE-150/CWE-117 출력 주입과 Shotgun Surgery가 발생했다. Ce=0 공유 커널로 단일 진실(SSOT)을 확립한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts(Ch.8 Shared Kernel), 클린 소프트웨어(REP · CCP · SDP · DIP),
#   굳코드 배드코드(입력 살균 · 불변식), 리팩터링 2판(Extract Function · Move Function), 실용주의 프로그래머(DRY),
#   Efficient Linux at the Command Line(killpg · SIGPIPE), 데이터 중심 어플리케이션 설계(Ch.8 타임아웃 · 프로세스 격리).
#   참고 표준: PEP 544 (https://peps.python.org/pep-0544/), POSIX.1-2024 Shell §2.8.2,
#   ECMA-48 5th Ed. (ISO/IEC 6429) §5.3/§5.4/§5.6, DEC VT500 Parser (https://vt100.net/emu/dec_ansi_parser),
#   CWE-150 (https://cwe.mitre.org/data/definitions/150.html), CWE-117, Unicode TR36,
#   no-color.org (https://no-color.org/), force-color.org (https://force-color.org/), clig.dev (https://clig.dev/),
#   RFC 8259 §7-8.1, Python signal Docs Note on SIGPIPE (https://docs.python.org/3/library/signal.html#note-on-sigpipe).
# [동작] 입력: CLI argv·환경변수·스트림·비신뢰 터미널 텍스트·자식 Popen·취소 토큰·CLI 핸들러 콜백 →
#   처리: ECMA-48/VT500 고정점 제거+잔여 ESC/C1 제거+BiDi/C0/C1/U+2028/U+2029 살균, SanitizingArgumentParser 오류 살균,
#   PEP 544 읽기 전용 CancellationToken 조합, POSIX killpg 회수, 색상 판정, SIGPIPE/SIGINT(130)/SIGTERM(143) 안전 종료 →
#   출력: 정제 문자열·색상 불리언·인터럽트 가능한 Future 결과·표준 종료 코드(내부 팬아웃 Ce=0)
# [확인] tests/test_quality_gates_shared.py, tests/test_cli_audit_core.py, tests/test_fault_injection.py,
#   tests/test_concurrency_and_signals.py, tests/test_quality_gates_mutation.py(Mutation Score >= 85%),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX killpg/SIGTERM 핸들러를 우선 사용하며 비-POSIX 또는 워커 스레드 실행 시 단일 프로세스/기본 시그널로 폴백한다.

"""Shared zero-dependency CLI runtime kernel for color, sanitization, signals, and process groups."""

from __future__ import annotations

import argparse
import os
import re
import signal
import subprocess
import sys
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future
from typing import Any, NoReturn, Protocol, TypeVar

VALID_COLOR_MODES: tuple[str, ...] = ("auto", "always", "never")
_SIGTERM_GRACE_SECONDS = 0.05
_LONE_SURROGATE_PATTERN = re.compile(r"[\ud800-\udfff]")
_JSON_C1_CONTROL_PATTERN = re.compile(r"[\x7f-\x9f]")
_CSI_PATTERN_SOURCE = (
    r"(?:\x1b\[|\x9b)[0-9:;<=>?\x00-\x17\x19\x1c-\x1f\x7f]*"
    r"(?:[ -/][ -/\x00-\x17\x19\x1c-\x1f\x7f]*)?[@-~]"
)
_OSC_PATTERN_SOURCE = (
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x84\x85\x88\x8d\x8e\x8f\x90\x98\x9a\x9b\x9c\x9d\x9e\x9f\n\r]*"
    r"(?:\x07|\x1b\\|\x9c)?"
)
_DCS_PATTERN_SOURCE = (
    r"(?:\x1bP|\x90)[^\x1b\x84\x85\x88\x8d\x8e\x8f\x90\x98\x9a\x9b\x9c\x9d\x9e\x9f\n\r]*"
    r"(?:\x1b\\|\x9c)?"
)
_CTRL_STRING_PATTERN_SOURCE = (
    r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])"
    r"[^\x1b\x84\x85\x88\x8d\x8e\x8f\x90\x98\x9a\x9b\x9c\x9d\x9e\x9f\n\r]*"
    r"(?:\x1b\\|\x9c)?"
)
_TWO_BYTE_ESC_PATTERN_SOURCE = r"\x1b(?:[ -/]+[0-~]|[0-OQ-WYZ\\`-~])"
_SINGLE_C1_PATTERN_SOURCE = r"[\x84\x85\x88\x8d\x8e\x8f\x9a\x9c]"

CSI_ESCAPE_PATTERN = re.compile(_CSI_PATTERN_SOURCE)
OSC_ESCAPE_PATTERN = re.compile(_OSC_PATTERN_SOURCE)
DCS_ESCAPE_PATTERN = re.compile(_DCS_PATTERN_SOURCE)
TERMINAL_ESCAPE_PATTERN = re.compile(  # ---- 1
    f"{_CSI_PATTERN_SOURCE}|{_OSC_PATTERN_SOURCE}|"
    f"{_CTRL_STRING_PATTERN_SOURCE}|{_TWO_BYTE_ESC_PATTERN_SOURCE}|"
    f"{_SINGLE_C1_PATTERN_SOURCE}"
)
_ESCAPE_OR_C1_BYTE_PATTERN = re.compile(r"[\x1b\x80-\x9f]")
CONTROL_CHAR_RUN_PATTERN = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
MAX_ESCAPE_STRIP_PASSES = 16
_ResultT = TypeVar("_ResultT")


class TtyStream(Protocol):
    """Structural stream contract supporting terminal TTY detection."""

    def isatty(self) -> bool:
        """Return True when the underlying stream is attached to an interactive TTY."""
        ...


class CancellationToken(Protocol):
    """Lightweight read-only cancellation signal satisfied structurally by threading.Event."""

    def is_set(self) -> bool:
        """Return True when cancellation has been requested."""
        ...


class CompositeCancellationToken:
    """Combine an internal threading.Event with an optional read-only external token."""

    def __init__(
        self,
        internal_event: threading.Event,
        external_token: CancellationToken | None = None,
    ) -> None:
        self._internal_event = internal_event
        self._external_token = external_token

    def is_set(self) -> bool:
        """Return True when either the internal event or external token is set."""
        if self._internal_event.is_set():
            return True
        return self._external_token is not None and self._external_token.is_set()


class SigtermInterrupt(BaseException):
    """Raised by SIGTERM handler so BaseException cleanup blocks always reap child trees."""


def sanitize_surrogates(text: str) -> str:
    """Replace PEP 383 lone UTF-16 surrogates with U+FFFD for RFC 8259 §8.1 UTF-8 safety."""
    if not text:
        return ""
    return _LONE_SURROGATE_PATTERN.sub("\ufffd", text)


def escape_c1_controls_for_json(rendered_json: str) -> str:
    r"""Escape U+007F..U+009F as JSON \u00xx so NO_COLOR stdout emits no literal C1 escapes."""
    return _JSON_C1_CONTROL_PATTERN.sub(
        lambda match: f"\\u{ord(match.group(0)):04x}",
        rendered_json,
    )


def strip_terminal_escapes(text: str) -> str:
    """Strip ECMA-48/VT500 escapes to a fixed point and remove orphaned ESC/C1 bytes (CWE-150)."""
    if not text or _ESCAPE_OR_C1_BYTE_PATTERN.search(text) is None:
        return text or ""
    current_text = text
    for _ in range(MAX_ESCAPE_STRIP_PASSES):
        stripped_text = TERMINAL_ESCAPE_PATTERN.sub("", current_text)
        if stripped_text == current_text:
            break
        current_text = stripped_text
    return _ESCAPE_OR_C1_BYTE_PATTERN.sub("", current_text)


def strip_format_characters(text: str) -> str:
    """Strip Unicode Cf format/zero-width/BiDi spoofing characters per Unicode TR36."""
    if not text:
        return ""
    return "".join(character for character in text if unicodedata.category(character) != "Cf")


def sanitize_terminal_text(text: str) -> str:
    """Neutralize escapes, surrogates, BiDi Cf, C0/C1 controls, and U+2028/U+2029 (CWE-150/117)."""
    if not text:
        return ""
    safe_text = sanitize_surrogates(text)
    safe_text = strip_terminal_escapes(safe_text)
    safe_text = strip_format_characters(safe_text)
    safe_text = CONTROL_CHAR_RUN_PATTERN.sub(" ", safe_text)
    return safe_text.strip()


class SanitizingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass sanitizing stderr error messages against CWE-150 escape injection."""

    def error(self, message: str) -> NoReturn:
        """Write usage and terminal-sanitized error message to stderr and exit with status 2."""
        self.prog = sanitize_terminal_text(self.prog)
        self.print_usage(sys.stderr)
        safe_message = sanitize_terminal_text(message)
        self.exit(2, f"{self.prog}: error: {safe_message}\n")


def extract_color_preference_from_argv(
    argv: Sequence[str] | None,
    valid_modes: Sequence[str] = VALID_COLOR_MODES,
) -> str:
    """Pre-scan argv (stopping at '--') so --color=never/always governs --help and parser errors."""
    tokens = sys.argv[1:] if argv is None else list(argv)
    preference = "auto"
    cursor = 0
    while cursor < len(tokens):
        token = tokens[cursor]
        if token == "--":
            break
        if token.startswith("--color="):
            raw_mode = token.split("=", 1)[1]
            if raw_mode in valid_modes:
                preference = raw_mode
        elif token == "--color" and cursor + 1 < len(tokens):
            raw_mode = tokens[cursor + 1]
            if raw_mode in valid_modes:
                preference = raw_mode
                cursor += 1
        cursor += 1
    return preference


def argv_requests_help(argv: Sequence[str] | None) -> bool:
    """Return True if -h or --help appears in argv prior to the '--' end-of-options delimiter."""
    tokens = sys.argv[1:] if argv is None else list(argv)
    for token in tokens:
        if token == "--":
            break
        if token in ("-h", "--help"):
            return True
    return False


def should_colorize_stream(  # ---- 2
    preference: str = "auto",
    env: Mapping[str, str] | None = None,
    stream: TtyStream | None = None,
) -> bool:
    """Apply --color > NO_COLOR > FORCE_COLOR > PYTHON_COLORS > TERM=dumb > isatty precedence."""
    if preference == "never":
        return False
    if preference == "always":
        return True
    source_env = os.environ if env is None else env
    if source_env.get("NO_COLOR"):
        return False
    force_color = source_env.get("FORCE_COLOR", "")
    if force_color and force_color != "0":
        return True
    python_colors = source_env.get("PYTHON_COLORS", "")
    if python_colors == "0":
        return False
    if python_colors == "1":
        return True
    if source_env.get("TERM") == "dumb":
        return False
    target_stream = sys.stdout if stream is None else stream
    return bool(hasattr(target_stream, "isatty") and target_stream.isatty())


def apply_ansi_style(text: str, ansi_sgr_code: str, enabled: bool) -> str:
    """Wrap text with ANSI SGR styling only when enabled."""
    if not enabled:
        return text
    return f"\x1b[{ansi_sgr_code}m{text}\x1b[0m"


def is_process_group_alive(process_group_id: int) -> bool:
    """Return True when any process remains alive in the given POSIX process group."""
    try:
        os.killpg(process_group_id, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _signal_process_tree(
    process: subprocess.Popen[Any],
    use_process_group: bool,
    target_signal: signal.Signals,
) -> None:
    if use_process_group and process.pid > 0:
        try:
            os.killpg(process.pid, target_signal)
            return
        except OSError:
            pass
    try:
        if process.poll() is None:
            process.send_signal(target_signal)
    except OSError:
        pass


def _terminate_single_process(process: subprocess.Popen[Any]) -> None:
    if process.poll() is not None:
        return
    _signal_process_tree(process, False, signal.SIGTERM)
    deadline = time.monotonic() + _SIGTERM_GRACE_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return
        time.sleep(0.01)
    _signal_process_tree(process, False, signal.SIGKILL)


def terminate_process_tree(  # ---- 3
    process: subprocess.Popen[Any],
    use_process_group: bool,
) -> None:
    """Gracefully terminate (SIGTERM -> grace -> SIGKILL) a child and its process group."""
    if process.pid is None or process.pid <= 0:
        return
    if not use_process_group:
        _terminate_single_process(process)
        return
    process.poll()
    if not is_process_group_alive(process.pid):
        return
    _signal_process_tree(process, True, signal.SIGTERM)
    deadline = time.monotonic() + _SIGTERM_GRACE_SECONDS
    while time.monotonic() < deadline:
        process.poll()
        if not is_process_group_alive(process.pid):
            return
        time.sleep(0.01)
    _signal_process_tree(process, True, signal.SIGKILL)


def silence_stdout_on_broken_pipe() -> None:  # ---- 4
    """Redirect fd 1 to /dev/null per Python official SIGPIPE guidance to prevent flush noise."""
    try:
        stdout_fd = sys.stdout.fileno()
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_fd, stdout_fd)
        finally:
            os.close(devnull_fd)
    except (OSError, ValueError, AttributeError):
        pass


def flush_on_system_exit(exit_exc: SystemExit) -> int:
    """Flush stdout on SystemExit (e.g. --help/--version), returning POSIX 141 on broken pipe."""
    raw_code = exit_exc.code
    normalized_code = 0 if raw_code is None else (raw_code if isinstance(raw_code, int) else 1)
    try:
        sys.stdout.flush()
    except BrokenPipeError:
        silence_stdout_on_broken_pipe()
        return 141 if normalized_code == 0 else normalized_code
    return normalized_code


def _handle_sigterm(_signum: int, _frame: Any) -> None:
    raise SigtermInterrupt()


def _install_sigterm_handler() -> Any:
    if not hasattr(signal, "SIGTERM"):
        return None
    try:
        return signal.signal(signal.SIGTERM, _handle_sigterm)
    except ValueError:
        return None


def _restore_sigterm_handler(previous_handler: Any) -> None:
    if previous_handler is None or not hasattr(signal, "SIGTERM"):
        return
    try:
        signal.signal(signal.SIGTERM, previous_handler)
    except ValueError:
        pass


def run_cli_with_cancel_guards(handler: Callable[[threading.Event], int]) -> int:
    """Execute a CLI handler with a shared cancel event and SIGPIPE/SIGINT/SIGTERM safety."""
    previous_sigterm = _install_sigterm_handler()
    cancel_event = threading.Event()
    try:
        exit_code = handler(cancel_event)
        sys.stdout.flush()
        return exit_code
    except SystemExit as exit_exc:
        return flush_on_system_exit(exit_exc)
    except BrokenPipeError:
        silence_stdout_on_broken_pipe()
        return 141
    except KeyboardInterrupt:
        cancel_event.set()
        return 130
    except SigtermInterrupt:
        cancel_event.set()
        return 143
    finally:
        cancel_event.set()
        _restore_sigterm_handler(previous_sigterm)


def run_cli_with_signal_guards(handler: Callable[[], int]) -> int:
    """Execute a zero-arg CLI handler with SIGPIPE, SIGINT (130), and SIGTERM (143) safety."""
    return run_cli_with_cancel_guards(lambda _cancel_event: handler())


def await_future_interruptibly(future: Future[_ResultT], poll_interval: float = 0.02) -> _ResultT:
    """Wait on a Future without holding threading.Condition across signal delivery."""
    while not future.done():
        time.sleep(poll_interval)
    return future.result()


# ======== 노트 ========
# 1 단일 소스 ECMA-48/VT500 터미널 살균 커널
#   설명: CSI(VT500 C0 통과 포함)·OSC·DCS/APC/PM/SOS·Fp/Fe/Fs 2바이트 ESC·단일 C1을 고정점 제거하고 잔여 ESC/C1과 U+2028/U+2029를 무력화해 cli-audit/arch-fitness/mut-audit 전역 CWE-150/CWE-117을 차단한다.
#   관련: ECMA-48 5th Ed. §5.3/§5.4/§5.6, DEC VT500 Parser, CWE-150, CWE-117, Unicode TR36, 굳코드 배드코드
#   개념: 공유 커널(Shared Kernel) · 고정점 살균 · 이스케이프 위조 차단
# 2 터미널 색상 우선순위 정책
#   설명: --color > NO_COLOR(비공백, "" 무시) > FORCE_COLOR(0 제외 비공백) > PYTHON_COLORS > TERM=dumb > isatty() 순으로 판정한다.
#   관련: no-color.org, force-color.org, clig.dev, cli_audit/render.py
#   개념: 환경 우선순위 · 무색 불변식
# 3 프로세스 그룹 안전 회수(killpg)
#   설명: POSIX killpg(3) 호출 전 pid > 0을 검사해 고아 손자 프로세스를 남기지 않으면서 자살 신호(killpg(0))를 원천 차단한다.
#   관련: POSIX.1-2024 killpg(3), Efficient Linux at the Command Line, 데이터 중심 어플리케이션 설계 Ch.8
#   개념: 프로세스 그룹 격리 · 방어적 시그널 전달
# 4 SIGPIPE 종료 플러시 잡음 차단
#   설명: dup2(devnull, 1)로 fd 1을 전환해 인터프리터 종료 시 2차 flush Exception ignored 경고를 차단한다.
#   관련: Python signal Docs Note on SIGPIPE (https://docs.python.org/3/library/signal.html#note-on-sigpipe)
#   개념: SIGPIPE 안전 종료
