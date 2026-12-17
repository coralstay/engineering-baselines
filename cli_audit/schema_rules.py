# ---
# title: cli-audit-schema-rules
# description: JSON Schema 2020-12 파이프 봉투 검증(CLI-07) 및 표준 6절 도움말 규약 평가기(CLI-08)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 CLI-06은 기본 전송 봉투 여부만 확인했고, 표준 JSON Schema 2020-12(cli-envelope.v1.schema.json)
#   필수 6필드(schema_version·tool·command·verdict·summary·items)와 표준 6절 도움말(Usage·Examples·Options·Exit Codes)
#   준수 여부를 기계적으로 감사하지 못했다. docs/cli-standards/03-unified-help-and-io-spec.md 규약을 순수 평가기로 분리한다.
# [동작] 입력: ProbeOutcome(파이프 프로브 또는 --help 프로브 결과) →
#   처리: JSON/NDJSON 스키마 2020-12 필수 키·타입 검증(CLI-07) 및 6절 도움말 구조·장식 배너 검사(CLI-08) →
#   출력: CheckResult 불변 값 객체(OS I/O 0건).
# [확인] tests/test_cli_catalog.py, arch-fitness.py --strict, ruff check, source-header lint --strict 통과.
# [한계] 도메인별 items 내부 커스텀 필드 의미 검증은 각 도구의 단위 테스트 책임이며, 본 모듈은 공통 스키마·도움말 규격만 검사한다.

"""Pure evaluators for CLI-07 (JSON Schema 2020-12 envelope) and CLI-08 (6-section help)."""

from __future__ import annotations

import json
import re

from cli_audit.models import CheckResult, CheckStatus, ProbeOutcome, RuleLevel

_ALLOWED_VERDICTS: frozenset[str] = frozenset({"PASS", "WARN", "FAIL"})
_BANNER_LINE_PATTERN = re.compile(r"^\s*([=*#~]{20,})\s*$")
_FIX_PIPE_SCHEMA = (
    "Conform stdout JSON to schemas/cli-envelope.v1.schema.json "
    "(schema_version=1, tool, command, verdict in PASS|WARN|FAIL, summary object, items array of objects) "
    "or NDJSON to schemas/cli-ndjson-record.v1.schema.json."
)
_FIX_HELP_CONTRACT = (
    "Align --help output with docs/cli-standards/03-unified-help-and-io-spec.md: "
    "no 20+ char decorative banners, include Usage, Examples, Options (-h/--help, --version, --json/--format), and Exit Codes."
)
_FIX_BROKEN_PIPE = (
    "Handle closed stdout pipes (EPIPE/SIGPIPE) cleanly without BrokenPipeError tracebacks on stderr "
    "and exit with POSIX status 141 (or signal -13)."
)
_BROKEN_PIPE_STDERR_MARKERS: tuple[str, ...] = (
    "BrokenPipeError",
    "Broken pipe",
    "write error",
    "Exception ignored",
    "Traceback (most recent call last):",
    "panicked at ",
)
_POSIX_SIGPIPE_EXIT_CODES: frozenset[int] = frozenset({141, -13})


def _is_non_empty_str(candidate: object) -> bool:
    return isinstance(candidate, str) and bool(candidate.strip())


def _validate_envelope_object(payload: dict[str, object]) -> list[str]:
    violations: list[str] = []
    version_value = payload.get("schema_version")
    if type(version_value) is not int or version_value != 1:
        violations.append("schema_version(int=1)")
    if not _is_non_empty_str(payload.get("tool")):
        violations.append("tool(non-empty str)")
    if not _is_non_empty_str(payload.get("command")):
        violations.append("command(non-empty str)")
    if payload.get("verdict") not in _ALLOWED_VERDICTS:
        violations.append("verdict(PASS|WARN|FAIL)")
    if not isinstance(payload.get("summary"), dict):
        violations.append("summary(object)")
    items_value = payload.get("items")
    if not isinstance(items_value, list) or not all(isinstance(entry, dict) for entry in items_value):
        violations.append("items(array<object>)")
    return violations


def _validate_ndjson_record(record: dict[str, object], line_number: int) -> list[str]:
    violations: list[str] = []
    version_value = record.get("schema_version")
    if type(version_value) is not int or version_value != 1:
        violations.append(f"line {line_number}: schema_version(int=1)")
    if not _is_non_empty_str(record.get("tool")):
        violations.append(f"line {line_number}: tool")
    if not _is_non_empty_str(record.get("command")):
        violations.append(f"line {line_number}: command")
    if record.get("verdict") not in _ALLOWED_VERDICTS:
        violations.append(f"line {line_number}: verdict(PASS|WARN|FAIL)")
    return violations


def _parse_ndjson_schema(stripped: str, exit_code: int | None) -> CheckResult:
    records: list[dict[str, object]] = []
    for line_number, raw_line in enumerate(stripped.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as decode_error:
            return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"Invalid NDJSON line {line_number}: {decode_error.msg}", exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
        if not isinstance(parsed, dict):
            return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"NDJSON line {line_number} must be a JSON object", exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
        violations = _validate_ndjson_record(parsed, line_number)
        if violations:
            return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"NDJSON schema mismatch: {', '.join(violations)}", exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
        records.append(parsed)
    if not records:
        return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, "Pipe stdout contains no NDJSON records", exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
    return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.PASS.value, f"Conforms to cli-ndjson-record.v1.schema.json ({len(records)} record(s))", exit_code)


_NDJSON_HEADER_KEYS: frozenset[str] = frozenset({"schema_version", "tool", "command", "verdict"})


def evaluate_pipe_schema_outcome(outcome: ProbeOutcome) -> CheckResult:
    """Evaluate CLI-07 (JSON Schema 2020-12 envelope / NDJSON contract) purely from ProbeOutcome."""
    if outcome.error is not None:
        return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"Pipe probe failed before schema check: {outcome.error}", outcome.exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
    stripped = outcome.stdout.strip()
    if not stripped:
        return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, "Empty stdout cannot satisfy cli-envelope.v1.schema.json", outcome.exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return _parse_ndjson_schema(stripped, outcome.exit_code)
    if not isinstance(parsed, dict):
        return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"JSON root must be object, got {type(parsed).__name__}", outcome.exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
    if "\n" not in stripped and "summary" not in parsed and "items" not in parsed and (set(parsed) - _NDJSON_HEADER_KEYS):
        ndjson_violations = _validate_ndjson_record(parsed, 1)
        if not ndjson_violations:
            return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.PASS.value, "Conforms to cli-ndjson-record.v1.schema.json (1 record(s))", outcome.exit_code)
    violations = _validate_envelope_object(parsed)
    if violations:
        return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"Envelope schema mismatch: {', '.join(violations)}", outcome.exit_code, remediation_hint=_FIX_PIPE_SCHEMA)
    return CheckResult("CLI-07", RuleLevel.MUST.value, CheckStatus.PASS.value, "Conforms to cli-envelope.v1.schema.json (schema_version=1, 6 canonical keys)", outcome.exit_code)


_REQUIRED_HELP_SECTIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Usage section", ("usage:", "사용법", "synopsis")),
    ("Examples section", ("examples:", "예시")),
    ("Options section", ("options:", "옵션")),
    ("Exit Codes section", ("exit codes", "종료 코드")),
)
_REQUIRED_HELP_FLAGS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("-h/--help flag", ("--help", "-h")),
    ("--version flag", ("--version",)),
    ("--json/--format flag", ("--json", "--format")),
)


def _find_help_contract_gaps(help_text: str) -> list[str]:
    gaps: list[str] = []
    if any(_BANNER_LINE_PATTERN.match(line) for line in help_text.splitlines()):
        gaps.append("decorative banner line(>=20 chars)")
    lowered = help_text.lower()
    for label, markers in _REQUIRED_HELP_SECTIONS:
        if not any(marker in lowered for marker in markers):
            gaps.append(label)
    for label, flags in _REQUIRED_HELP_FLAGS:
        if not any(flag in help_text for flag in flags):
            gaps.append(label)
    return gaps


def evaluate_help_contract_outcome(outcome: ProbeOutcome) -> CheckResult:
    """Evaluate CLI-08 (unified 6-section --help & common options contract)."""
    if outcome.error is not None or not outcome.stdout.strip():
        return CheckResult("CLI-08", RuleLevel.SHOULD.value, CheckStatus.WARN.value, "Cannot evaluate unified help contract: empty or errored --help output", outcome.exit_code, remediation_hint=_FIX_HELP_CONTRACT)
    gaps = _find_help_contract_gaps(outcome.stdout)
    if gaps:
        return CheckResult("CLI-08", RuleLevel.SHOULD.value, CheckStatus.WARN.value, f"Unified 6-section help gaps: {', '.join(gaps)}", outcome.exit_code, remediation_hint=_FIX_HELP_CONTRACT)
    return CheckResult("CLI-08", RuleLevel.SHOULD.value, CheckStatus.PASS.value, "Conforms to unified 6-section help contract (Usage/Examples/Options/Exit Codes)", outcome.exit_code)


def evaluate_broken_pipe_outcome(
    outcome: ProbeOutcome,
    *,
    allowed_exit_codes: frozenset[int] = _POSIX_SIGPIPE_EXIT_CODES,
) -> CheckResult:
    """Evaluate CLI-09 (closed-pipe EPIPE/SIGPIPE stderr cleanliness and POSIX 141/-13 exit)."""
    if outcome.error is not None:
        return CheckResult("CLI-09", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"Closed-pipe probe failed: {outcome.error}", outcome.exit_code, remediation_hint=_FIX_BROKEN_PIPE)
    for marker in _BROKEN_PIPE_STDERR_MARKERS:
        if marker in outcome.stderr:
            return CheckResult("CLI-09", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"Closed stdout pipe leaked {marker!r} to stderr (exit {outcome.exit_code})", outcome.exit_code, remediation_hint=_FIX_BROKEN_PIPE)
    if outcome.exit_code not in allowed_exit_codes:
        return CheckResult("CLI-09", RuleLevel.MUST.value, CheckStatus.FAIL.value, f"Expected POSIX SIGPIPE exit code 141 (or -13) on closed pipe, got {outcome.exit_code}", outcome.exit_code, remediation_hint=_FIX_BROKEN_PIPE)
    return CheckResult("CLI-09", RuleLevel.MUST.value, CheckStatus.PASS.value, f"Handled closed stdout pipe cleanly (exit {outcome.exit_code}, no BrokenPipeError on stderr)", outcome.exit_code)
