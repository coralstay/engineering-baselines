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
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from cli_audit.models import CheckResult, CheckStatus, ProbeOutcome, RuleLevel
from cli_audit.sanitize import find_terminal_escapes, has_unhandled_crash_signature
from cli_catalog.models import DEFAULT_CATALOG_PATH, DEFAULT_WORKSPACE_BIN_DIR, load_catalog

MAX_PIPE_STDIN_BYTES = 2 * 1024 * 1024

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


def _extract_target_from_record(record: dict[str, object]) -> str | None:
    keys: tuple[str, ...] = ("cmd", "target", "path", "rel_path", "relative_path", "file", "file_path")
    if "schema_version" not in record:
        keys = (*keys, "command")
    for candidate_key in keys:
        value = record.get(candidate_key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_targets_from_json_object(parsed: object) -> list[str] | None:
    if not isinstance(parsed, dict):
        return None
    for list_key in ("items", "results", "tools"):
        entries = parsed.get(list_key)
        if isinstance(entries, list):
            return [
                candidate
                for entry in entries
                if isinstance(entry, dict) and entry.get("provider") != "prereq"
                for candidate in (_extract_target_from_record(entry),)
                if candidate is not None
            ]
    single = _extract_target_from_record(parsed)
    return [single] if single is not None else []


def _parse_single_target_line(line: str) -> str | None:
    if not line:
        return None
    if not line.startswith("{"):
        return line
    try:
        parsed_line = json.loads(line)
    except json.JSONDecodeError as decode_error:
        raise ValueError(f"Invalid NDJSON line on --targets-from stdin: {decode_error.msg}") from decode_error
    if isinstance(parsed_line, dict) and parsed_line.get("provider") != "prereq":
        return _extract_target_from_record(parsed_line)
    return None


def parse_pipe_targets_text(raw_text: str) -> tuple[str, ...]:
    """Parse target commands/paths from plain lines, AE-01 JSON envelopes, or NDJSON streams."""
    stripped = raw_text.strip()
    if not stripped:
        return ()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        extracted = _extract_targets_from_json_object(parsed)
        if extracted is not None:
            resolved_json = tuple(dict.fromkeys(extracted))
            if any("\x00" in target for target in resolved_json):
                raise ValueError("--targets-from stdin contains NUL byte")
            return resolved_json
    targets = [
        candidate
        for raw_line in raw_text.splitlines()
        for candidate in (_parse_single_target_line(raw_line.strip()),)
        if candidate is not None
    ]
    resolved_targets = tuple(dict.fromkeys(targets))
    if any("\x00" in target for target in resolved_targets):
        raise ValueError("--targets-from stdin contains NUL byte")
    return resolved_targets


def read_pipe_targets(stdin_stream: TextIO, *, max_bytes: int = MAX_PIPE_STDIN_BYTES) -> tuple[str, ...]:
    """Read bounded target entries from stdin for `--targets-from -` pipe composition."""
    chunks: list[str] = []
    total_bytes = 0
    while True:
        chunk = stdin_stream.read(65536)
        if not chunk:
            break
        if "\x00" in chunk:
            raise ValueError("--targets-from stdin contains NUL byte")
        total_bytes += len(chunk.encode("utf-8", errors="surrogatepass"))
        if total_bytes > max_bytes:
            raise ValueError(f"--targets-from stdin exceeds {max_bytes} bytes limit")
        chunks.append(chunk)
    return parse_pipe_targets_text("".join(chunks))


def default_catalog_path_str() -> str:
    """Return string path of default bin-cli-catalog.json."""
    return str(DEFAULT_CATALOG_PATH)


def resolve_catalog_audit_plan(
    catalog_arg: str,
    requested_names: Sequence[str],
) -> tuple[list[str], tuple[tuple[str, tuple[str, ...]], ...]]:
    """Load bin-cli-catalog.json and expand per-command targets and {repo} pipe probes."""
    catalog_path = Path(catalog_arg).expanduser()
    catalog = load_catalog(catalog_path)
    workspace_root = DEFAULT_WORKSPACE_BIN_DIR.parent
    filter_set = set(requested_names)
    targets: list[str] = []
    probe_pairs: list[tuple[str, tuple[str, ...]]] = []
    for entry in catalog.commands:
        if filter_set and entry.command_name not in filter_set:
            continue
        bin_candidate = DEFAULT_WORKSPACE_BIN_DIR / entry.command_name
        resolved_target = str(bin_candidate) if bin_candidate.exists() else entry.command_name
        expanded_probe = entry.pipe_probe.replace("{repo}", str((workspace_root / entry.repo).resolve()))
        targets.append(resolved_target)
        probe_pairs.append((resolved_target, tuple(shlex.split(expanded_probe))))
    if not targets:
        raise ValueError("No catalog commands matched the requested targets")
    return targets, tuple(probe_pairs)
