# ---
# title: tests-support
# description: engineering-baselines 테스트 스위트 공용 헬퍼(스크립트 생성 · 도구 실행 · Fake 포트 · Pairwise · ECMA-48 오라클)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 2,586줄 단일 test_advanced_quality.py를 도메인별 6개 테스트 모듈로 분해할 때 공통 픽스처·모의 포트·
#   NIST Pairwise 생성기·클린룸 ECMA-48 오라클을 재사용 가능하고 피트니스 통과하는 단일 헬퍼로 응집한다.
#   참고 도서: 리팩터링 2판(Extract Module · Extract Function), 유닛 테스팅 단위 테스트(테스트 픽스처 분리),
#   Building Evolutionary Architectures 2nd Ed.(Holistic Fitness Scope).
#   참고 표준: NIST SP 800-142, ECMA-48 ISO/IEC 6429, PEP 544.
# [동작] 입력: 임시 디렉터리·스크립트 본문·Pairwise 요인 매핑·테스트 입력 문자열 →
#   처리: 실행 스크립트 생성, 격리 CLI 실행, FakeResolver/FakeProber/ReadOnlyCancelToken 제공,
#   2-way 커버링 어레이 및 클린룸 ECMA-48 제거 오라클 계산 →
#   출력: 결정론적 테스트 픽스처 및 오라클 결과
# [확인] `arch-fitness.py --strict tests`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 테스트 전용 지원 모듈이며 프로덕션 코드에서 임포트하지 않는다.

from __future__ import annotations

import io
import itertools
import os
import random
import stat
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cli_audit.models import (  # noqa: E402
    CancellationToken,
    ProbeOutcome,
    ProbeRequest,
    ResolvedExecutable,
)

CLI_AUDIT_SCRIPT = REPO_ROOT / "cli-audit.py"
MUT_AUDIT_SCRIPT = REPO_ROOT / "mut-audit.py"
ARCH_FITNESS_SCRIPT = REPO_ROOT / "arch-fitness.py"
SYSTEM_PY39 = Path("/usr/bin/python3")


def make_script(
    directory: Path,
    name: str,
    body: str,
    *,
    executable: bool = True,
    shebang: str | None = None,
) -> Path:
    """Write a temporary executable script with explicit permissions."""
    script_path = directory / name
    script_path.parent.mkdir(parents=True, exist_ok=True)
    header = shebang or f"#!{sys.executable}"
    script_path.write_text(f"{header}\n{body}", encoding="utf-8")
    mode = stat.S_IRUSR | stat.S_IWUSR | (stat.S_IXUSR if executable else 0)
    os.chmod(script_path, mode)
    return script_path


def run_tool(
    script: Path,
    args: Sequence[str],
    *,
    python_exec: str | None = None,
    env_override: Mapping[str, str | None] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one of the repository CLIs in a clean subprocess without writing bytecode."""
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_override is not None:
        for key, value in env_override.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
    return subprocess.run(
        [python_exec or sys.executable, "-B", str(script), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=str(cwd) if cwd else None,
        check=False,
    )


def _pick_best_pairwise_row(
    keys: Sequence[str],
    factors: Mapping[str, Sequence[Any]],
    uncovered_pairs: set[tuple[int, Any, int, Any]],
    rng: random.Random,
) -> dict[str, Any]:
    best_row: dict[str, Any] = {}
    best_gain = -1
    pair_indices = list(itertools.combinations(range(len(keys)), 2))
    for _ in range(48):
        candidate = {key: rng.choice(list(factors[key])) for key in keys}
        gain = sum(
            1
            for first_index, second_index in pair_indices
            if (
                first_index,
                candidate[keys[first_index]],
                second_index,
                candidate[keys[second_index]],
            )
            in uncovered_pairs
        )
        if gain > best_gain:
            best_gain = gain
            best_row = candidate
    if best_gain <= 0:
        seed_pair = next(iter(uncovered_pairs))
        best_row = {key: factors[key][0] for key in keys}
        best_row[keys[seed_pair[0]]] = seed_pair[1]
        best_row[keys[seed_pair[2]]] = seed_pair[3]
    return best_row


def generate_pairwise_covering_array(factors: Mapping[str, Sequence[Any]]) -> list[dict[str, Any]]:
    """Pure-stdlib greedy NIST SP 800-142 2-way covering array builder covering 100% of value pairs."""
    keys = list(factors.keys())
    pair_indices = list(itertools.combinations(range(len(keys)), 2))
    uncovered_pairs: set[tuple[int, Any, int, Any]] = {
        (first_index, first_value, second_index, second_value)
        for first_index, second_index in pair_indices
        for first_value in factors[keys[first_index]]
        for second_value in factors[keys[second_index]]
    }
    rng = random.Random(20261211)
    covering_rows: list[dict[str, Any]] = []
    while uncovered_pairs:
        best_row = _pick_best_pairwise_row(keys, factors, uncovered_pairs, rng)
        covering_rows.append(best_row)
        for first_index, second_index in pair_indices:
            uncovered_pairs.discard(
                (
                    first_index,
                    best_row[keys[first_index]],
                    second_index,
                    best_row[keys[second_index]],
                )
            )
    return covering_rows


_ORACLE_SINGLE_C1 = frozenset(("\x84", "\x85", "\x88", "\x8d", "\x8e", "\x8f", "\x9a", "\x9c"))
_ORACLE_STRING_C1 = frozenset(("\x90", "\x98", "\x9e", "\x9f"))
_ORACLE_BREAK_CHARS = frozenset(("\n", "\r", "\x9b", "\x9d")) | _ORACLE_STRING_C1 | _ORACLE_SINGLE_C1


def _is_oracle_csi_passthrough(codepoint: int) -> bool:
    return 0x00 <= codepoint <= 0x17 or codepoint == 0x19 or 0x1C <= codepoint <= 0x1F or codepoint == 0x7F


def _skip_csi(text: str, start: int) -> int | None:
    position = start
    total_length = len(text)
    in_intermediate = False
    while position < total_length:
        codepoint = ord(text[position])
        if _is_oracle_csi_passthrough(codepoint):
            position += 1
            continue
        if not in_intermediate and 0x30 <= codepoint <= 0x3F:
            position += 1
            continue
        if 0x20 <= codepoint <= 0x2F:
            in_intermediate = True
            position += 1
            continue
        if 0x40 <= codepoint <= 0x7E:
            return position + 1
        return None
    return None


def _skip_line_bounded_string(text: str, start: int, *, allow_bel: bool) -> int:
    position = start
    total_length = len(text)
    while position < total_length:
        char = text[position]
        if char == "\x9c" or (allow_bel and char == "\x07"):
            return position + 1
        if char in _ORACLE_BREAK_CHARS:
            return position
        if char == "\x1b":
            if position + 1 < total_length and text[position + 1] == "\\":
                return position + 2
            return position
        position += 1
    return position


def _skip_esc_sequence(text: str, position: int) -> int | None:
    total_length = len(text)
    if position + 1 >= total_length:
        return None
    nxt = text[position + 1]
    if nxt == "[":
        return _skip_csi(text, position + 2)
    if nxt == "]":
        return _skip_line_bounded_string(text, position + 2, allow_bel=True)
    if nxt in ("P", "X", "^", "_"):
        return _skip_line_bounded_string(text, position + 2, allow_bel=False)
    if 0x20 <= ord(nxt) <= 0x2F:
        cursor = position + 2
        while cursor < total_length and 0x20 <= ord(text[cursor]) <= 0x2F:
            cursor += 1
        if cursor < total_length and 0x30 <= ord(text[cursor]) <= 0x7E:
            return cursor + 1
        return None
    if 0x30 <= ord(nxt) <= 0x7E:
        return position + 2
    return None


def _cleanroom_strip_single_pass(text: str) -> str:
    output: list[str] = []
    position = 0
    total_length = len(text)
    while position < total_length:
        char = text[position]
        if char == "\x1b":
            next_position = _skip_esc_sequence(text, position)
            if next_position is not None:
                position = next_position
                continue
        elif char == "\x9b":
            next_position = _skip_csi(text, position + 1)
            if next_position is not None:
                position = next_position
                continue
        elif char == "\x9d":
            position = _skip_line_bounded_string(text, position + 1, allow_bel=True)
            continue
        elif char in _ORACLE_STRING_C1:
            position = _skip_line_bounded_string(text, position + 1, allow_bel=False)
            continue
        elif char in _ORACLE_SINGLE_C1:
            position += 1
            continue
        output.append(char)
        position += 1
    return "".join(output)


def cleanroom_strip_ecma48(text: str) -> str:
    """Clean-room ECMA-48/VT500 fixed-point reference oracle for Differential Testing (Diff-2)."""
    current = text
    for _ in range(16):
        stripped = _cleanroom_strip_single_pass(current)
        if stripped == current:
            break
        current = stripped
    return "".join(char for char in current if char != "\x1b" and not (0x80 <= ord(char) <= 0x9F))


class ReadOnlyCancelToken:
    """Minimal read-only CancellationToken with no .set() method to enforce PEP 544 ISP."""

    def __init__(self, initial: bool = False) -> None:
        self._flag = initial

    def is_set(self) -> bool:
        return self._flag

    def trigger(self) -> None:
        self._flag = True


class FakeResolver:
    """In-memory ExecutableResolver stub for pure ContractAuditor unit tests."""

    def __init__(self, resolutions: Mapping[str, ResolvedExecutable]) -> None:
        self._resolutions = dict(resolutions)

    def resolve(self, target: str, env: Mapping[str, str] | None = None) -> ResolvedExecutable:
        del env
        return self._resolutions.get(target, ResolvedExecutable(None, None, f"Missing: {target}"))


class FakeProber:
    """In-memory ProcessProber stub honoring first-class cancel_event contract."""

    def __init__(self, outcomes: Mapping[tuple[str, tuple[str, ...], bool], ProbeOutcome]) -> None:
        self._outcomes = dict(outcomes)
        self.recorded_requests: list[ProbeRequest] = []
        self.recorded_cancel_tokens: list[CancellationToken | None] = []

    def probe(
        self,
        request: ProbeRequest,
        cancel_event: CancellationToken | None = None,
    ) -> ProbeOutcome:
        self.recorded_requests.append(request)
        self.recorded_cancel_tokens.append(cancel_event)
        if cancel_event is not None and cancel_event.is_set():
            return ProbeOutcome(None, "", "", "Probe cancelled")
        key = (request.executable, request.probe_arguments, request.disable_color)
        return self._outcomes.get(key, ProbeOutcome(0, "Usage: default\n", ""))


def wait_for_pidfile(pidfile: Path, timeout_seconds: float = 5.0) -> int | None:
    """Wait until pidfile exists and contains a complete integer PID to avoid open/write TOCTOU."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if pidfile.exists():
            content = pidfile.read_text(encoding="utf-8").strip()
            if content.isdigit():
                return int(content)
        time.sleep(0.02)
    return None


def cleanup_subprocess(process: subprocess.Popen[Any]) -> None:
    """Ensure a test subprocess is terminated, reaped, and its stdio pipes closed."""
    if process.poll() is None:
        process.kill()
        try:
            process.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    for pipe in (process.stdout, process.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass


class DummyStream(io.StringIO):
    """Minimal TextIO stream stub overriding isatty() for color and parser tests across Py3.9+."""

    def __init__(self, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty
