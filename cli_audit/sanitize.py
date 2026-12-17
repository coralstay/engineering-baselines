# ---
# title: cli-audit-sanitize
# description: 단일 ECMA-48 상태기계 기반 7/8-bit 이스케이프 탐지·고정점 제거·유니코드 Cf/제어문자·PEP 383 서로게이트 살균 모듈
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 3중 중복된 ECMA-48 정규식·상태기계는 다중 행 OSC/DCS 개행 침식, C1 인터리브 카운트 불일치,
#   raw_bytes 차감 누락뿐 아니라 Fs(\x1bc RIS)·Fp(\x1b7/\x1b8)·APC/PM/SOS·단일 C1(\x8d)·VT500 C0-in-CSI 미탐과
#   U+2028/U+2029 행 위조(CWE-117/CWE-150)를 허용했다. cli_runtime 공유 커널과 단일 ECMA-48/VT500 상태기계로 통합한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts(Connascence of Algorithm/Position), 굳코드 배드코드(입력 살균·불변식),
#   리팩터링 2판(Extract Class · Replace Primitive with Object), 실용주의 프로그래머(DRY),
#   Code Complete 2(Ch.8 방어적 프로그래밍), Fluent Python(Ch.4 유니코드와 바이트).
#   참고 표준: ECMA-48 5th Ed. (ISO/IEC 6429) §5.3/§5.4/§5.6 (https://ecma-international.org/publications-and-standards/standards/ecma-48/),
#   Paul Williams DEC VT500 Parser (https://vt100.net/emu/dec_ansi_parser),
#   RFC 3629 UTF-8 (https://www.rfc-editor.org/info/rfc3629/), CWE-150, CWE-117, CWE-1333, PEP 383, RFC 8259 §8.1, Unicode TR36 BiDi.
# [동작] 입력: 원시 bytes 또는 디코딩된 str →
#   처리: Enum 상태·불변 _StepResult 기반 O(N) 단일 ECMA-48/VT500 상태기계로 CSI(C0 통과 포함)·OSC·DCS/APC/PM/SOS·Fp/Fe/Fs·단일 C1을
#   증분 카운트·스팬 추출하고, cli_runtime 공유 커널의 고정점 살균(잔여 ESC/C1 및 U+2028/U+2029 제거)으로 정제 →
#   출력: 터미널·JSON 출력에 안전한 정제 문자열 및 일관된 탐지 결과
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_properties.py, tests/test_cli_audit_core.py,
#   tests/test_advanced_strategies.py(ECMA-48/VT500 오라클 차분 · 다중 행 보존 · ReDoS O(N)),
#   tests/test_quality_gates_mutation.py(Mutation Score >= 85%) 통과.
# [한계] 비표준 벤더 사설 시퀀스 중 종료 바이트 없이 개행을 넘는 다중 행 제어 문자열 본문은 행 경계에서 절단 정제해 다음 행을 보존한다.

"""Single-engine ECMA-48/VT500 escape scanner, fixed-point stripper, and crash detector."""

from __future__ import annotations

import codecs
import re
from collections import Counter
from dataclasses import dataclass
from enum import Enum

from cli_runtime import (
    CONTROL_CHAR_RUN_PATTERN,
    CSI_ESCAPE_PATTERN,
    DCS_ESCAPE_PATTERN,
    MAX_ESCAPE_STRIP_PASSES,
    OSC_ESCAPE_PATTERN,
    TERMINAL_ESCAPE_PATTERN,
    sanitize_surrogates,
    sanitize_terminal_text,
    strip_format_characters,
    strip_terminal_escapes,
)

_SINGLE_C1_CONTROLS = frozenset(("\x84", "\x85", "\x88", "\x8d", "\x8e", "\x8f", "\x9a", "\x9c"))
_RAW_SINGLE_C1_CONTROLS = frozenset(chr(0xDC00 + ord(char)) for char in _SINGLE_C1_CONTROLS)
_C1_STRING_INTRODUCERS = frozenset(("\x90", "\x98", "\x9e", "\x9f"))
_RAW_C1_STRING_INTRODUCERS = frozenset(("\udc90", "\udc98", "\udc9e", "\udc9f"))
_C1_INTRODUCERS = frozenset(("\x9b", "\x9d", "\udc9b", "\udc9d")) | _C1_STRING_INTRODUCERS | _RAW_C1_STRING_INTRODUCERS
_C1_BREAK_CHARS = _C1_INTRODUCERS | _SINGLE_C1_CONTROLS | _RAW_SINGLE_C1_CONTROLS

_ESCAPE_INTRODUCER_PATTERN = re.compile(
    r"[\x1b\x84\x85\x88\x8d\x8e\x8f\x90\x98\x9a\x9b\x9c\x9d\x9e\x9f]"
)
_SURROGATE_ESCAPE_INTRODUCER_PATTERN = re.compile(  # ---- 1
    r"[\x1b\x84\x85\x88\x8d\x8e\x8f\x90\x98\x9a\x9b\x9c\x9d\x9e\x9f"
    r"\udc84\udc85\udc88\udc8d\udc8e\udc8f\udc90\udc98\udc9a\udc9b\udc9c\udc9d\udc9e\udc9f]"
)

TRACEBACK_MARKER = "Traceback (most recent call last):"
RUST_PANIC_PATTERN = re.compile(r"thread '[^']*' panicked at ")
GO_PANIC_PATTERN = re.compile(r"(?:^|\n)panic: .+\n+goroutine \d+")


class _ScannerState(Enum):
    """Explicit ECMA-48 incremental parser states replacing raw string constants."""

    NORMAL = "normal"
    ESC = "esc"
    ESC_INTERMEDIATE = "esc_intermediate"
    CSI_PARAM = "csi_param"
    CSI_INTERMEDIATE = "csi_intermediate"
    OSC = "osc"
    DCS = "dcs"
    RAW_OSC_START = "raw_osc_start"
    RAW_OSC_DIGITS = "raw_osc_digits"
    RAW_OSC_PREFIXED = "raw_osc_prefixed"
    RAW_OSC_BODY = "raw_osc_body"
    RAW_DCS = "raw_dcs"


@dataclass(frozen=True)
class _StepResult:
    """Structured state transition outcome eliminating raw (int, bool) tuple CoP."""

    hits: int = 0
    reprocess: bool = False
    end_offset: int = 1


def _is_csi_passthrough_codepoint(codepoint: int) -> bool:
    """Return True for VT500 C0/DEL bytes executed/ignored inside CSI without aborting it."""
    if 0x00 <= codepoint <= 0x17 or codepoint == 0x19:
        return True
    return 0x1C <= codepoint <= 0x1F or codepoint == 0x7F


class _Ecma48StateMachine:  # ---- 2
    """Single-source O(N) ECMA-48/VT500 state machine driving counting and detection."""

    def __init__(self, *, allow_surrogate_c1: bool = True) -> None:
        self._allow_surrogate_c1 = allow_surrogate_c1
        self._introducer_pattern = (
            _SURROGATE_ESCAPE_INTRODUCER_PATTERN
            if allow_surrogate_c1
            else _ESCAPE_INTRODUCER_PATTERN
        )
        self._state = _ScannerState.NORMAL
        self._pending_terminator_esc = False
        self._sequence_start = 0

    def _is_single_c1(self, character: str) -> bool:
        if character in _SINGLE_C1_CONTROLS:
            return True
        return self._allow_surrogate_c1 and character in _RAW_SINGLE_C1_CONTROLS

    def _is_c1_break(self, character: str) -> bool:
        if character not in _C1_BREAK_CHARS:
            return False
        return self._allow_surrogate_c1 or ord(character) < 0xD800

    def _enter_introducer(self, character: str, position: int) -> None:
        self._pending_terminator_esc = False
        self._sequence_start = position
        if character == "\x1b":
            self._state = _ScannerState.ESC
        elif character in ("\x9b", "\udc9b"):
            self._state = _ScannerState.CSI_PARAM
        elif character == "\x9d":
            self._state = _ScannerState.OSC
        elif character in _C1_STRING_INTRODUCERS:
            self._state = _ScannerState.DCS
        elif character == "\udc9d":
            self._state = _ScannerState.RAW_OSC_START
        elif character in _RAW_C1_STRING_INTRODUCERS:
            self._state = _ScannerState.RAW_DCS

    def _step_esc(self, character: str) -> _StepResult:
        codepoint = ord(character)
        if character == "[":
            self._state = _ScannerState.CSI_PARAM
            return _StepResult()
        if character == "]":
            self._state = _ScannerState.OSC
            return _StepResult()
        if character in ("P", "X", "^", "_"):
            self._state = _ScannerState.DCS
            return _StepResult()
        if 0x20 <= codepoint <= 0x2F:
            self._state = _ScannerState.ESC_INTERMEDIATE
            return _StepResult()
        self._state = _ScannerState.NORMAL
        if 0x30 <= codepoint <= 0x7E:
            return _StepResult(hits=1, end_offset=1)
        return _StepResult(reprocess=True)

    def _step_esc_intermediate(self, character: str) -> _StepResult:
        codepoint = ord(character)
        if 0x20 <= codepoint <= 0x2F:
            return _StepResult()
        self._state = _ScannerState.NORMAL
        if 0x30 <= codepoint <= 0x7E:
            return _StepResult(hits=1, end_offset=1)
        return _StepResult(reprocess=True)

    def _step_csi(self, character: str) -> _StepResult:
        codepoint = ord(character)
        if _is_csi_passthrough_codepoint(codepoint):
            return _StepResult()
        if self._state == _ScannerState.CSI_PARAM and 0x30 <= codepoint <= 0x3F:
            return _StepResult()
        if 0x20 <= codepoint <= 0x2F:
            self._state = _ScannerState.CSI_INTERMEDIATE
            return _StepResult()
        self._state = _ScannerState.NORMAL
        if 0x40 <= codepoint <= 0x7E:
            return _StepResult(hits=1, end_offset=1)
        return _StepResult(reprocess=True)

    def _finish_pending_terminator_esc(
        self,
        character: str,
        position: int,
        count_unterminated: bool,
    ) -> _StepResult:
        self._pending_terminator_esc = False
        if character == "\\":
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1, end_offset=1)
        self._state = _ScannerState.ESC
        self._sequence_start = position - 1
        return _StepResult(hits=1 if count_unterminated else 0, reprocess=True, end_offset=-1)

    def _step_string_sequence(
        self,
        character: str,
        position: int,
        *,
        allow_bel: bool,
    ) -> _StepResult:
        if self._pending_terminator_esc:
            return self._finish_pending_terminator_esc(
                character,
                position,
                count_unterminated=True,
            )
        if character in ("\x9c", "\udc9c") or (allow_bel and character == "\x07"):
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1, end_offset=1)
        if character in ("\n", "\r"):
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1, end_offset=0)
        if self._is_c1_break(character):
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1, reprocess=True, end_offset=0)
        if character == "\x1b":
            self._pending_terminator_esc = True
        return _StepResult()

    def _advance_raw_osc_prefix(self, character: str) -> _StepResult:
        if character == "\x1b":
            self._pending_terminator_esc = True
            if self._state != _ScannerState.RAW_OSC_PREFIXED:
                self._state = _ScannerState.RAW_OSC_BODY
            return _StepResult()
        if self._state == _ScannerState.RAW_OSC_START:
            next_state = (
                _ScannerState.RAW_OSC_DIGITS
                if "0" <= character <= "9"
                else _ScannerState.RAW_OSC_BODY
            )
            self._state = next_state
        elif self._state == _ScannerState.RAW_OSC_DIGITS:
            if character == ";":
                self._state = _ScannerState.RAW_OSC_PREFIXED
            elif not ("0" <= character <= "9"):
                self._state = _ScannerState.RAW_OSC_BODY
        return _StepResult()

    def _step_raw_osc(self, character: str, position: int) -> _StepResult:
        is_prefixed = self._state == _ScannerState.RAW_OSC_PREFIXED
        if self._pending_terminator_esc:
            return self._finish_pending_terminator_esc(
                character,
                position,
                count_unterminated=is_prefixed,
            )
        if character in ("\x07", "\x9c", "\udc9c"):
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1, end_offset=1)
        if character in ("\n", "\r"):
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1 if is_prefixed else 0, end_offset=0)
        if self._is_c1_break(character):
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1 if is_prefixed else 0, reprocess=True, end_offset=0)
        return self._advance_raw_osc_prefix(character)

    def _step_raw_dcs(self, character: str, position: int) -> _StepResult:
        if self._pending_terminator_esc:
            return self._finish_pending_terminator_esc(
                character,
                position,
                count_unterminated=False,
            )
        if character in ("\x9c", "\udc9c"):
            self._state = _ScannerState.NORMAL
            return _StepResult(hits=1, end_offset=1)
        if character in ("\n", "\r"):
            self._state = _ScannerState.NORMAL
            return _StepResult()
        if self._is_c1_break(character):
            self._state = _ScannerState.NORMAL
            return _StepResult(reprocess=True)
        if character == "\x1b":
            self._pending_terminator_esc = True
        return _StepResult()

    def _advance_active_state(self, character: str, position: int) -> _StepResult:
        if self._state == _ScannerState.ESC:
            return self._step_esc(character)
        if self._state == _ScannerState.ESC_INTERMEDIATE:
            return self._step_esc_intermediate(character)
        if self._state in (_ScannerState.CSI_PARAM, _ScannerState.CSI_INTERMEDIATE):
            return self._step_csi(character)
        if self._state in (_ScannerState.OSC, _ScannerState.DCS):
            allow_bel = self._state == _ScannerState.OSC
            return self._step_string_sequence(character, position, allow_bel=allow_bel)
        if self._state == _ScannerState.RAW_DCS:
            return self._step_raw_dcs(character, position)
        return self._step_raw_osc(character, position)

    def _consume_normal_introducer(
        self,
        decoded_chunk: str,
        cursor: int,
        spans: list[tuple[int, int]] | None,
    ) -> tuple[int, int] | None:
        match = self._introducer_pattern.search(decoded_chunk, cursor)
        if match is None:
            return None
        matched_char = match.group(0)
        if self._is_single_c1(matched_char):
            if spans is not None:
                spans.append((match.start(), match.end()))
            return match.end(), 1
        self._enter_introducer(matched_char, match.start())
        return match.end(), 0

    def scan_text(self, decoded_chunk: str, spans: list[tuple[int, int]] | None = None) -> int:
        """Advance state over decoded_chunk, optionally collecting matched (start, end) spans."""
        if not decoded_chunk:
            return 0
        if (
            self._state == _ScannerState.NORMAL
            and self._introducer_pattern.search(decoded_chunk) is None
        ):
            return 0
        detected_count = 0
        cursor = 0
        chunk_length = len(decoded_chunk)
        while cursor < chunk_length:
            if self._state == _ScannerState.NORMAL:
                normal_advance = self._consume_normal_introducer(decoded_chunk, cursor, spans)
                if normal_advance is None:
                    break
                cursor, immediate_hits = normal_advance
                detected_count += immediate_hits
                continue
            sequence_start_before_step = self._sequence_start
            step = self._advance_active_state(decoded_chunk[cursor], cursor)
            if step.hits:
                detected_count += step.hits
                if spans is not None:
                    spans.append((sequence_start_before_step, cursor + step.end_offset))
            if not step.reprocess:
                cursor += 1
        return detected_count

    def finish_text(self, total_length: int, spans: list[tuple[int, int]] | None = None) -> int:
        """Finalize any unterminated line-bounded OSC/DCS sequence at EOF."""
        detected_count = 0
        if self._state in (_ScannerState.OSC, _ScannerState.DCS, _ScannerState.RAW_OSC_PREFIXED):
            detected_count = 1
            if spans is not None:
                end_position = total_length - 1 if self._pending_terminator_esc else total_length
                spans.append((self._sequence_start, end_position))
        self._state = _ScannerState.NORMAL
        self._pending_terminator_esc = False
        return detected_count


class IncrementalEscapeScanner:
    """O(N) stateful ECMA-48 & RFC 3629 UTF-8 incremental scanner handling arbitrary splits."""

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="surrogateescape")
        self._machine = _Ecma48StateMachine(allow_surrogate_c1=True)

    def feed(self, chunk: bytes) -> int:
        """Decode and scan the next raw byte chunk, returning newly completed escape counts."""
        if not chunk:
            return 0
        decoded_chunk = self._decoder.decode(chunk, final=False)
        return self._machine.scan_text(decoded_chunk)

    def finish(self) -> int:
        """Flush trailing UTF-8 bytes and unterminated line-bounded escapes at EOF."""
        trailing_text = self._decoder.decode(b"", final=True)
        detected_count = self._machine.scan_text(trailing_text)
        return detected_count + self._machine.finish_text(len(trailing_text))


def _extract_escape_spans(text: str, *, allow_surrogate_c1: bool) -> list[tuple[int, int]]:
    if not text:
        return []
    machine = _Ecma48StateMachine(allow_surrogate_c1=allow_surrogate_c1)
    spans: list[tuple[int, int]] = []
    machine.scan_text(text, spans=spans)
    machine.finish_text(len(text), spans=spans)
    return spans


def count_raw_terminal_escapes(raw_bytes: bytes) -> int:
    """Count ECMA-48 7/8-bit escapes using RFC 3629 UTF-8 surrogateescape via the single engine."""
    if not raw_bytes:
        return 0
    scanner = IncrementalEscapeScanner()
    return scanner.feed(raw_bytes) + scanner.finish()


def find_terminal_escapes(text: str, raw_bytes: bytes = b"") -> list[str]:
    """Detect ECMA-48 §5.3/§5.4/§5.6 CSI, OSC, DCS, and 2-byte ESC sequences without byte drops."""
    text_spans = _extract_escape_spans(text, allow_surrogate_c1=False)
    detected = [text[start:end] for start, end in text_spans]
    if raw_bytes:
        raw_decoded = raw_bytes.decode("utf-8", errors="surrogateescape")
        raw_spans = _extract_escape_spans(raw_decoded, allow_surrogate_c1=True)
        raw_matches = [raw_decoded[start:end] for start, end in raw_spans]
        remaining_text_counts = Counter(detected)
        for raw_match in raw_matches:
            if remaining_text_counts[raw_match] > 0:
                remaining_text_counts[raw_match] -= 1
            else:
                detected.append(raw_match)
    return detected


def extract_preview_line(text: str, max_length: int = 80) -> str:  # ---- 3
    """Extract the first visible non-garbage line after full ECMA-48/BiDi/control sanitization."""
    if max_length <= 0 or not text:
        return ""
    cleaned_text = strip_terminal_escapes(sanitize_surrogates(text))
    for raw_line in cleaned_text.splitlines():
        without_format = strip_format_characters(raw_line)
        normalized_line = CONTROL_CHAR_RUN_PATTERN.sub(" ", without_format).strip()
        if normalized_line and normalized_line.replace("\ufffd", "").strip():
            return normalized_line[:max_length].rstrip()
    return ""


def has_unhandled_crash_signature(text: str) -> bool:
    """Detect unhandled Python tracebacks, Rust panics, and Go goroutine panics."""
    if not text:
        return False
    if TRACEBACK_MARKER in text:
        return True
    return bool(RUST_PANIC_PATTERN.search(text) or GO_PANIC_PATTERN.search(text))


__all__ = [
    "CONTROL_CHAR_RUN_PATTERN",
    "CSI_ESCAPE_PATTERN",
    "DCS_ESCAPE_PATTERN",
    "GO_PANIC_PATTERN",
    "MAX_ESCAPE_STRIP_PASSES",
    "OSC_ESCAPE_PATTERN",
    "RUST_PANIC_PATTERN",
    "TERMINAL_ESCAPE_PATTERN",
    "TRACEBACK_MARKER",
    "IncrementalEscapeScanner",
    "count_raw_terminal_escapes",
    "extract_preview_line",
    "find_terminal_escapes",
    "has_unhandled_crash_signature",
    "sanitize_surrogates",
    "sanitize_terminal_text",
    "strip_format_characters",
    "strip_terminal_escapes",
]


# ======== 노트 ========
# 1 ECMA-48 7/8-bit 전체 introducer 패턴
#   설명: ESC(\x1b), CSI/OSC/DCS/SOS/PM/APC introducer, 단일 8-bit C1 제어(\x8d RI 등) 및 PEP 383 surrogateescape 원시 바이트를 단일 패턴으로 색인한다.
#   관련: ECMA-48 5th Ed. (ISO/IEC 6429) §5.3/§5.4/§5.6, DEC VT500 Parser, CWE-150
#   개념: O(N) 빠른 경로 · 7/8-bit C1 통합
# 2 단일 O(N) ECMA-48/VT500 + RFC 3629 UTF-8 상태기계
#   설명: Fs(\x1bc RIS)·Fp(\x1b7/\x1b8)·APC/PM/SOS·단일 C1(\x8d)·VT500 C0-in-CSI(\x1b[31\x00m)를 RFC 3629 UTF-8 surrogateescape와 함께 O(N)으로 탐지한다.
#   관련: ECMA-48 5th Ed. §5.3/§5.4/§5.6, Paul Williams DEC VT500 Parser, RFC 3629, PEP 383, Fluent Python Ch.4
#   개념: O(N) 유한 상태기계 · VT500 호환 탐지
# 3 cli_runtime 공유 커널 기반 고정점 살균 및 미리보기 추출
#   설명: strip_terminal_escapes·sanitize_terminal_text를 cli_runtime 단일 진실에 위임해 중첩 이스케이프 위조, 잔여 ESC/C1 누출, U+2028/U+2029 행 위조를 원천 차단한다.
#   관련: cli_runtime.py, CWE-150 (https://cwe.mitre.org/data/definitions/150.html), CWE-117, 굳코드 배드코드
#   개념: 고정점 수렴 · 터미널 이스케이프 주입 방어
