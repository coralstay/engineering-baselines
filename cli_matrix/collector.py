# ---
# title: cli-matrix-collector
# description: Antigravity·Claude Code 트랜스크립트 및 직접 명령 입력에서 턴별 명령 실행 이벤트 수집기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-18'
# updated_date: '2026-12-18'
# ---
# [왜] Antigravity(transcript.jsonl)와 Claude Code(session JSONL / PostToolUse 훅 로그)가 서로 다른
#   이벤트 스키마를 쓰므로, 관찰자 효과 없이 공통 턴 단위 RawInvocation 스트림으로 정규화해 수집한다.
# [동작] 입력: 트랜스크립트 파일 경로(최대 64 MiB) 또는 단일 명령줄/표준 입력 → 처리: 포맷 자동 감지,
#   USER_INPUT/user 기준 턴 경계 분할, run_command/Bash 호출 및 종료 코드 매칭 → 출력: RawTurn 목록.
# [확인] tests/test_cli_matrix.py 및 실제 Antigravity transcript.jsonl 도그푸딩 실행으로 검증.
# [한계] 트랜스크립트 내 명령 문자열이 truncated_fields로 잘린 경우 잘린 앞부분에 포함된 명령만 추출된다.

"""Collect per-turn CLI command executions from Antigravity and Claude Code JSONL transcripts."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_TRANSCRIPT_BYTES = 64 * 1024 * 1024
_EXIT_CODE_TEXT_PATTERN = re.compile(r"Command exited with code (-?\d+)\.")


@dataclass(frozen=True)
class RawCommandEvent:
    """Single shell command execution observed inside an agent turn."""

    step_index: int | None
    command_line: str
    exit_code: int | None


@dataclass(frozen=True)
class RawTurn:
    """Grouped shell command events belonging to one user turn."""

    turn_index: int
    timestamp_utc: str
    events: tuple[RawCommandEvent, ...]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_exit_code(record: dict[str, Any]) -> int | None:
    raw_code = record.get("exit_code")
    if isinstance(raw_code, int) and not isinstance(raw_code, bool):
        return raw_code
    content = record.get("content")
    if isinstance(content, str):
        match = _EXIT_CODE_TEXT_PATTERN.search(content)
        if match:
            return int(match.group(1))
    return None


def _extract_antigravity_commands(record: dict[str, Any]) -> list[str]:
    tool_calls = record.get("tool_calls")
    if not isinstance(tool_calls, list):
        return []
    commands: list[str] = []
    for call in tool_calls:
        if not isinstance(call, dict):
            continue
        if call.get("name") != "run_command":
            continue
        args = call.get("args")
        if isinstance(args, dict) and isinstance(args.get("CommandLine"), str):
            commands.append(args["CommandLine"])
    return commands


def _extract_claude_message_commands(record: dict[str, Any]) -> list[str]:
    message = record.get("message")
    blocks = message.get("content") if isinstance(message, dict) else None
    if not isinstance(blocks, list):
        return []
    found: list[str] = []
    for block in blocks:
        if not isinstance(block, dict) or block.get("type") != "tool_use" or block.get("name") != "Bash":
            continue
        tool_input = block.get("input")
        if isinstance(tool_input, dict) and isinstance(tool_input.get("command"), str):
            found.append(tool_input["command"])
    return found


def _extract_claude_commands(record: dict[str, Any]) -> list[str]:
    commands: list[str] = []
    tool_input = record.get("tool_input")
    if record.get("tool_name") == "Bash" and isinstance(tool_input, dict):
        command_text = tool_input.get("command")
        if isinstance(command_text, str):
            commands.append(command_text)
    if record.get("event") == "PostToolUse" and record.get("tool") == "Bash":
        command_text = record.get("command")
        if isinstance(command_text, str):
            commands.append(command_text)
    commands.extend(_extract_claude_message_commands(record))
    return commands


def _is_turn_boundary(record: dict[str, Any]) -> bool:
    record_type = record.get("type")
    if record_type == "USER_INPUT":
        return True
    if record_type == "user" and not record.get("isMeta"):
        message = record.get("message")
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            return True
    return record.get("event") == "UserPromptSubmit"


def _iter_jsonl_records(source_path: Path) -> list[dict[str, Any]]:
    if not source_path.is_file():
        raise ValueError(f"Transcript file not found: {source_path}")
    size = source_path.stat().st_size
    if size > MAX_TRANSCRIPT_BYTES:
        raise ValueError(f"Transcript exceeds {MAX_TRANSCRIPT_BYTES} bytes limit: {size}")
    records: list[dict[str, Any]] = []
    with source_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                loaded = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(loaded, dict):
                records.append(loaded)
    return records


def detect_agent_from_records(records: list[dict[str, Any]], fallback: str = "unknown") -> str:
    """Infer agent family ('antigravity' or 'claude') from JSONL event schema."""
    for record in records[:50]:
        if record.get("type") in ("USER_INPUT", "PLANNER_RESPONSE"):
            return "antigravity"
        if record.get("event") in ("UserPromptSubmit", "PostToolUse") or "parentUuid" in record:
            return "claude"
    return fallback


def _attach_pending_exit_code(
    record: dict[str, Any],
    events: list[RawCommandEvent],
    pending_indices: list[int],
) -> None:
    if not pending_indices or record.get("type") not in ("GENERIC", "tool_result"):
        return
    exit_code = _extract_exit_code(record)
    if exit_code is None:
        return
    target_position = pending_indices.pop(0)
    previous = events[target_position]
    events[target_position] = RawCommandEvent(previous.step_index, previous.command_line, exit_code)


def collect_turns_from_transcript(source_path: Path) -> tuple[str, list[RawTurn]]:
    """Parse Antigravity or Claude JSONL transcript into ordered per-turn command events."""
    records = _iter_jsonl_records(source_path)
    agent = detect_agent_from_records(records)
    turns: list[RawTurn] = []
    turn_number = 0
    turn_timestamp = _utc_now_iso()
    current_events: list[RawCommandEvent] = []
    pending_indices: list[int] = []

    def _flush_turn() -> None:
        if turn_number > 0:
            turns.append(RawTurn(turn_number, turn_timestamp, tuple(current_events)))
        current_events.clear()
        pending_indices.clear()

    for record in records:
        record_ts = str(record.get("created_at") or record.get("timestamp") or _utc_now_iso())
        if _is_turn_boundary(record):
            _flush_turn()
            turn_number += 1
            turn_timestamp = record_ts
            continue
        if turn_number == 0:
            turn_number = 1
            turn_timestamp = record_ts
        step_index = record.get("step_index") if isinstance(record.get("step_index"), int) else None
        commands = _extract_antigravity_commands(record) or _extract_claude_commands(record)
        for command_text in commands:
            pending_indices.append(len(current_events))
            current_events.append(RawCommandEvent(step_index=step_index, command_line=command_text, exit_code=None))
        if not commands:
            _attach_pending_exit_code(record, current_events, pending_indices)
    _flush_turn()
    return agent, turns


def build_single_command_turn(
    command_line: str,
    turn_index: int = 1,
    exit_code: int | None = None,
) -> list[RawTurn]:
    """Build a one-turn snapshot input directly from a recorded shell command string."""
    event = RawCommandEvent(step_index=None, command_line=command_line, exit_code=exit_code)
    return [RawTurn(turn_index=max(1, turn_index), timestamp_utc=_utc_now_iso(), events=(event,))]
