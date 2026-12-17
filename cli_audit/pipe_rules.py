# ---
# title: cli-audit-pipe-rules
# description: AE-01 · AE-09 명령줄 간 파이프 JSON/NDJSON 봉투 계약(CLI-06) 순수 평가기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 cli-audit(CLI-01~05)는 도움말·버전·NO_COLOR·미지원 플래그만 검증했고, 명령줄 도구 간 파이프 통신 시
#   stdout이 유효한 RFC 8259 JSON/NDJSON 봉투(schema_version·tool·verdict/status)인지와 터미널 제어문자 오염 여부를
#   블랙박스로 검증하지 못했다. docs/cli-standards/02-agent-ergonomic-cli-spec.md(AE-01 · AE-09)에 따라 CLI-06을 분리한다.
# [동작] 입력: `--pipe-probe` 실행 결과 ProbeOutcome →
#   처리: 종료 코드(0/1)·크래시 시그니처·ANSI/OSC 이스케이프·RFC 8259 JSON 또는 NDJSON 객체 파싱·필수 봉투 키 검증 →
#   출력: CLI-06 CheckResult 불변 값 객체(OS I/O 0건)
# [확인] tests/test_pipe_communication_constraints.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 파이프 출력의 도메인 의미 정확성은 각 도구 자체 단위·계약 테스트가 담당하며, 본 모듈은 전송 봉투 규격만 검증한다.

"""Pure evaluator for CLI-06 (AE-01 / AE-09 pipe JSON/NDJSON envelope contract)."""

from __future__ import annotations

import json

from cli_audit.models import CheckResult, CheckStatus, ProbeOutcome, RuleLevel
from cli_audit.sanitize import find_terminal_escapes, has_unhandled_crash_signature

_FIX_PIPE_JSON = (
    "Emit pure RFC 8259 JSON or NDJSON objects with schema_version, tool, and verdict/status "
    "to stdout (exit 0 or 1), keeping logs on stderr with zero ANSI escapes."
)
_VALID_PIPE_EXIT_CODES: frozenset[int] = frozenset({0, 1})


def _parse_json_or_ndjson_objects(stdout_text: str) -> tuple[list[dict[str, object]] | None, str]:
    stripped = stdout_text.strip()
    if not stripped:
        return None, "stdout is empty under pipe probe"
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return _parse_ndjson_lines(stripped)
    if not isinstance(parsed, dict):
        return None, f"stdout JSON root must be an object, got {type(parsed).__name__}"
    return [parsed], "JSON"


def _parse_ndjson_lines(stripped: str) -> tuple[list[dict[str, object]] | None, str]:
    objects: list[dict[str, object]] = []
    for line_index, raw_line in enumerate(stripped.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as decode_error:
            return None, f"invalid JSON/NDJSON at line {line_index}: {decode_error.msg}"
        if not isinstance(item, dict):
            return None, f"NDJSON line {line_index} must be a JSON object"
        objects.append(item)
    return (objects, "NDJSON") if objects else (None, "stdout contains no NDJSON objects")


def _missing_envelope_keys(payload: dict[str, object]) -> list[str]:
    missing: list[str] = []
    if not isinstance(payload.get("schema_version"), int) or isinstance(payload.get("schema_version"), bool):
        missing.append("schema_version(int)")
    if not isinstance(payload.get("tool"), str) or not str(payload.get("tool")).strip():
        missing.append("tool(str)")
    has_verdict = isinstance(payload.get("verdict"), str) or isinstance(payload.get("status"), str)
    if not has_verdict:
        missing.append("verdict|status(str)")
    return missing


def evaluate_pipe_json_outcome(outcome: ProbeOutcome) -> CheckResult:
    """Evaluate CLI-06 (AE-01 / AE-09 pipe JSON/NDJSON envelope contract) purely from ProbeOutcome."""
    if outcome.error is not None:
        return CheckResult(
            "CLI-06",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"Pipe probe failed: {outcome.error}",
            outcome.exit_code,
            remediation_hint=_FIX_PIPE_JSON,
        )
    if outcome.exit_code not in _VALID_PIPE_EXIT_CODES:
        return CheckResult(
            "CLI-06",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"Pipe probe exited with unexpected code {outcome.exit_code} (expected 0 or 1)",
            outcome.exit_code,
            remediation_hint=_FIX_PIPE_JSON,
        )
    combined = f"{outcome.stdout}\n{outcome.stderr}"
    if outcome.streamed_crash_detected or has_unhandled_crash_signature(combined):
        return CheckResult(
            "CLI-06",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "Unhandled crash or traceback signature detected during pipe probe",
            outcome.exit_code,
            remediation_hint=_FIX_PIPE_JSON,
        )
    if outcome.raw_escape_count > 0 or find_terminal_escapes(combined):
        return CheckResult(
            "CLI-06",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "Terminal escape sequence detected in pipe probe output under NO_COLOR=1",
            outcome.exit_code,
            remediation_hint=_FIX_PIPE_JSON,
        )
    return _evaluate_parsed_envelope(outcome)


def _evaluate_parsed_envelope(outcome: ProbeOutcome) -> CheckResult:
    objects, format_label = _parse_json_or_ndjson_objects(outcome.stdout)
    if objects is None:
        return CheckResult(
            "CLI-06",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"Pipe stdout is not valid JSON/NDJSON object stream: {format_label}",
            outcome.exit_code,
            remediation_hint=_FIX_PIPE_JSON,
        )
    for index, payload in enumerate(objects, start=1):
        missing = _missing_envelope_keys(payload)
        if missing:
            return CheckResult(
                "CLI-06",
                RuleLevel.MUST.value,
                CheckStatus.FAIL.value,
                f"Pipe {format_label} record #{index} missing AE-01 envelope fields: {', '.join(missing)}",
                outcome.exit_code,
                remediation_hint=_FIX_PIPE_JSON,
            )
    return CheckResult(
        "CLI-06",
        RuleLevel.MUST.value,
        CheckStatus.PASS.value,
        f"Valid pipe {format_label} envelope ({len(objects)} record(s), exit {outcome.exit_code})",
        outcome.exit_code,
    )
