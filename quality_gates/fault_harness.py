# ---
# title: quality-gates-fault-harness
# description: 순수 Python 3.9+ stdlib 기반 5종 재사용 장애 주입 하네스(ENOSPC/EACCES · BrokenPipe · 서브프로세스 카오스 · Short-Read · 적대적 경로)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 정상·경계 단위 테스트만으로는 ENOSPC/EACCES 중도 실패 시 임시 파일(.tmp) 잔류, SIGPIPE/BrokenPipeError
#   Traceback 누출, 좀비/고아 프로세스, 소켓 Short-Read, 깨진/순환 심링크·0000 디렉터리 결함을 검증하기 어렵다.
#   참고 도서: 데이터 중심 어플리케이션 설계(Martin Kleppmann Ch.8 부분 실패),
#   유닛 테스팅 단위 테스트(관찰 가능 행동 중심 장애 검증), Fluent Python(컨텍스트 매니저 수명 관리),
#   Efficient Linux at the Command Line(시그널·파이프·프로세스 그룹).
#   참고 표준: Principles of Chaos Engineering (https://principlesofchaos.org/),
#   POSIX.1-2024, CWE-150/367, Python signal Docs Note on SIGPIPE.
# [동작] 입력: 대상 객체·속성·errno, 임시 디렉터리·모드, 소켓·페이로드 →
#   처리: ContextDecorator로 장애를 안전 주입하고 종료 시 원본 함수·sys.stdout·디렉터리 권한을 자동 복원 →
#   출력: 재현 가능한 결정론적 장애 시나리오(AdversarialPathFixture 등)
# [확인] tests/test_fault_injection.py, tests/test_concurrency_and_signals.py(Fault-Injection 5대 카오스 + Concurrency),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX 파일 권한(chmod 0o000)과 심볼릭 링크를 전제하며 root 권한 실행 시 OS가 0o000 접근 거부를 우회할 수 있다.

from __future__ import annotations

import errno
import os
import stat
import sys
import time
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AdversarialPathFixture:
    """Collection of adversarial filesystem paths created inside an isolated temporary directory."""

    base_dir: Path
    broken_symlink: Path
    cyclic_symlink_a: Path
    cyclic_symlink_b: Path
    nfc_korean_file: Path
    nfd_korean_file: Path
    special_chars_file: Path
    dash_prefixed_file: Path
    locked_directory: Path
    locked_child_file: Path


class _BrokenPipeStream:
    """File-like stream raising BrokenPipeError(EPIPE) on write/flush for SIGPIPE testing."""

    def write(self, _text: str) -> int:
        raise BrokenPipeError(errno.EPIPE, "Broken pipe")

    def flush(self) -> None:
        raise BrokenPipeError(errno.EPIPE, "Broken pipe")

    def isatty(self) -> bool:
        return False


@contextmanager
def inject_fs_fault(  # ---- 1
    target_object: Any,
    attribute_name: str,
    *,
    errno_code: int = errno.ENOSPC,
    fail_on_call: int = 1,
) -> Iterator[dict[str, int]]:
    """Patch a filesystem callable to raise OSError(errno_code) on the N-th invocation."""
    original_callable = getattr(target_object, attribute_name)
    call_tracker = {"calls": 0}

    def _faulty_wrapper(*positional_args: Any, **keyword_args: Any) -> Any:
        call_tracker["calls"] += 1
        if call_tracker["calls"] == fail_on_call:
            raise OSError(errno_code, os.strerror(errno_code))
        return original_callable(*positional_args, **keyword_args)

    setattr(target_object, attribute_name, _faulty_wrapper)
    try:
        yield call_tracker
    finally:
        setattr(target_object, attribute_name, original_callable)


@contextmanager
def inject_broken_pipe() -> Iterator[None]:
    """Replace sys.stdout with a stream that immediately raises BrokenPipeError(EPIPE)."""
    original_stdout = sys.stdout
    sys.stdout = _BrokenPipeStream()  # type: ignore[assignment]
    try:
        yield
    finally:
        sys.stdout = original_stdout


def _chaos_script_body(mode: str, pidfile_path: Path | None) -> str:
    if mode == "hang":
        return "import time\ntime.sleep(30)\n"
    if mode == "sigabrt":
        return (
            "import os, signal, sys\n"
            "if '--help' in sys.argv: print('Usage: chaos'); sys.exit(0)\n"
            "if '--version' in sys.argv: print('chaos 1.0.0'); sys.exit(0)\n"
            "os.kill(os.getpid(), signal.SIGABRT)\n"
        )
    if mode == "orphan_child":
        pid_line = f"open({str(pidfile_path)!r}, 'w').write(str(child.pid))\n" if pidfile_path else ""
        return (
            "import subprocess, time\n"
            "child = subprocess.Popen(['/bin/sleep', '30'])\n"
            f"{pid_line}"
            "time.sleep(30)\n"
        )
    if mode == "corrupt_utf8":
        return (
            "import sys\n"
            "if '--help' in sys.argv: sys.stdout.buffer.write(b'\\xff\\xfe\\x80\\n'); sys.exit(0)\n"
            "sys.stderr.buffer.write(b'\\xfferr\\n'); sys.exit(2)\n"
        )
    if mode == "oom_bomb":
        return (
            "import sys\n"
            "chunk = b'A' * 65536\n"
            "for step in range(160):\n"
            "    if step == 120: sys.stdout.buffer.write(b'\\x1b[31mLEAK\\x1b[0m')\n"
            "    sys.stdout.buffer.write(chunk)\n"
            "sys.exit(0 if '--help' in sys.argv else 2)\n"
        )
    if mode == "pty_ansi_leak":
        return (
            "import sys\n"
            "if '--help' in sys.argv:\n"
            "    if sys.stdout.isatty(): print('\\x1b[31mUsage: pty-leak\\x1b[0m')\n"
            "    else: print('Usage: pty-leak')\n"
            "    sys.exit(0)\n"
            "if '--version' in sys.argv: print('pty-leak 1.0.0'); sys.exit(0)\n"
            "sys.exit(2)\n"
        )
    if mode == "setsid_escape":
        return (
            "import os, subprocess, sys\n"
            "subprocess.Popen(['/bin/sleep', '10'], start_new_session=True, stdout=sys.stdout, stderr=sys.stderr)\n"
            "sys.exit(0)\n"
        )
    raise ValueError(f"Unknown subprocess chaos mode: {mode!r}")


def inject_subprocess_chaos(  # ---- 2
    directory: Path,
    script_name: str,
    mode: str,
    *,
    pidfile_path: Path | None = None,
) -> Path:
    """Materialize an executable chaos test script inside directory for fault testing."""
    script_path = directory / script_name
    script_path.parent.mkdir(parents=True, exist_ok=True)
    body = _chaos_script_body(mode, pidfile_path)
    script_path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    os.chmod(script_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    return script_path


def send_socket_short_read(
    client_socket: Any,
    payload: bytes,
    *,
    split_at: int = 4,
    delay_seconds: float = 0.01,
    eof_after: int | None = None,
) -> None:
    """Transmit payload in fragmented short-read segments with optional mid-stream EOF."""
    effective_payload = payload if eof_after is None else payload[:eof_after]
    if split_at <= 0 or split_at >= len(effective_payload):
        if effective_payload:
            client_socket.sendall(effective_payload)
        return
    client_socket.sendall(effective_payload[:split_at])
    if delay_seconds > 0:
        time.sleep(delay_seconds)
    client_socket.sendall(effective_payload[split_at:])


@contextmanager
def inject_adversarial_paths(base_dir: Path) -> Iterator[AdversarialPathFixture]:
    """Create adversarial symlinks, NFC/NFD Korean paths, special names, and 0o000 dir with safe cleanup."""
    base_dir.mkdir(parents=True, exist_ok=True)
    broken_symlink = base_dir / "broken-symlink"
    broken_symlink.symlink_to(base_dir / "nonexistent-target")

    cyclic_a = base_dir / "cycle-a"
    cyclic_b = base_dir / "cycle-b"
    cyclic_a.symlink_to(cyclic_b)
    cyclic_b.symlink_to(cyclic_a)

    nfc_dir = base_dir / "nfc"
    nfd_dir = base_dir / "nfd"
    nfc_dir.mkdir(exist_ok=True)
    nfd_dir.mkdir(exist_ok=True)
    nfc_file = nfc_dir / unicodedata.normalize("NFC", "한글파일.py")
    nfd_file = nfd_dir / unicodedata.normalize("NFD", "한글파일.py")
    nfc_file.write_text("print('nfc')\n", encoding="utf-8")
    nfd_file.write_text("print('nfd')\n", encoding="utf-8")

    special_file = base_dir / "space 'quote' name.py"
    special_file.write_text("print('special')\n", encoding="utf-8")
    dash_file = base_dir / "-dash-leading.py"
    dash_file.write_text("print('dash')\n", encoding="utf-8")

    locked_dir = base_dir / "locked-0000"
    locked_dir.mkdir(exist_ok=True)
    locked_child = locked_dir / "secret.py"
    locked_child.write_text("print('locked')\n", encoding="utf-8")
    os.chmod(locked_dir, 0)
    try:
        yield AdversarialPathFixture(
            base_dir=base_dir,
            broken_symlink=broken_symlink,
            cyclic_symlink_a=cyclic_a,
            cyclic_symlink_b=cyclic_b,
            nfc_korean_file=nfc_file,
            nfd_korean_file=nfd_file,
            special_chars_file=special_file,
            dash_prefixed_file=dash_file,
            locked_directory=locked_dir,
            locked_child_file=locked_child,
        )
    finally:
        os.chmod(locked_dir, stat.S_IRWXU)


# ======== 노트 ========
# 1 N번째 호출 파일시스템 오류 주입
#   설명: ENOSPC/EACCES/EIO를 지정 호출 순번에 주입해 atomic_write_text의 롤백·무잔류 불변식을 검증한다.
#   관련: 데이터 중심 어플리케이션 설계(Martin Kleppmann Ch.8), quality_gates/shared.py, tests/test_fault_injection.py
#   개념: 결정론적 장애 주입 · 원자적 쓰기 검증
# 2 격리된 임시 디렉터리 서브프로세스 카오스
#   설명: Blast Radius를 임시 디렉터리에 격리해 OOM·시그널·탈출 손자 프로세스 카오스를 결정론적으로 재현한다.
#   관련: Principles of Chaos Engineering (https://principlesofchaos.org/), POSIX.1-2024, tests/test_fault_injection.py
#   개념: Blast Radius 격리 · 카오스 엔지니어링
