# ---
# title: cli-matrix-parser
# description: 셸 명령줄 파이프 분해기 및 bin-cli-catalog.json 3계층(self·oss·builtin·unregistered) 분류기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-18'
# updated_date: '2026-12-18'
# ---
# [왜] 에이전트가 한 턴에 실행한 복합 셸 문자열(파이프·세미콜론·&&·환경변수 접두·경로 포함 바이너리)에서
#   실제 호출된 명령어 이름과 파이프 단계를 결정론적으로 추출해 3계층 카탈로그와 대조한다.
#   참고 표준: POSIX.1-2024 Shell Command Language §2.3/§2.9, bin-cli-catalog.json SSOT.
# [동작] 입력: 원시 셸 명령 문자열 및 CatalogIndex → 처리: JSON 문자열 언래핑, shlex(폴백 정규식) 토큰화,
#   제어문·리다이렉션·환경변수 제거, 실행 파일 베이스명 정규화 및 계층 분류 → 출력: ParsedPipeline 목록.
# [확인] tests/test_cli_matrix.py, arch-fitness.py --strict, ruff check, source-header lint --strict 통과.
# [한계] sh -c 또는 파이썬 subprocess 내부의 2차 중첩 프로세스는 정적 파싱 범위를 벗어나 최상위 호출 표면만 집계한다.

"""Pure-functional shell pipeline tokenizer and 3-tier catalog classifier."""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_ENV_ASSIGN_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIR_TOKEN_PATTERN = re.compile(r"^[0-9]*[<>]+(&[0-9-]+)?$")
_CHAIN_SPLIT_TOKENS: frozenset[str] = frozenset({";", "&&", "||", "&", "\n"})
_STATEMENT_SKIP_KEYWORDS: frozenset[str] = frozenset({
    "for", "in", "case", "esac", "select", "function",
    "local", "declare", "typeset", "readonly", "return", "break",
    "continue", "shift", "set", "unset", "setopt", "unsetopt",
    "true", "false", ":", "exit", "trap", "wait", "fi", "done",
})
_PREFIX_SKIP_KEYWORDS: frozenset[str] = frozenset({
    "if", "then", "else", "elif", "do", "while", "until", "time",
    "{", "}", "(", ")", "!", "[", "[[", "]", "]]",
    "source", ".", "exec", "command", "builtin", "nohup", "env",
})
_TRUNCATED_MARKER_PATTERN = re.compile(r"\.\.\.\s*\[truncated[^\]]*\]", re.IGNORECASE)
_LINE_CONTINUATION_PATTERN = re.compile(r"\\\r?\n")
_FALLBACK_SPLIT_PATTERN = re.compile(r"(?:&&|\|\||[;\n])")
_FALLBACK_WORD_PATTERN = re.compile(r"""[^\s|"'`;()<>]+""")


@dataclass(frozen=True)
class CatalogIndex:
    """Immutable lookup index mapping command basenames to their catalog tier."""

    self_cmds: frozenset[str]
    oss_cmds: frozenset[str]
    builtin_cmds: frozenset[str]

    def classify(self, command_name: str) -> str:
        """Return 'self', 'oss', 'builtin', or 'unregistered' for a normalized command."""
        if command_name in self.self_cmds:
            return "self"
        if command_name in self.oss_cmds:
            return "oss"
        if command_name in self.builtin_cmds:
            return "builtin"
        return "unregistered"


def _extract_command_set(raw: dict[str, Any], key: str) -> frozenset[str]:
    entries = raw.get(key, [])
    return frozenset(str(item["cmd"]) for item in entries if isinstance(item, dict) and "cmd" in item)


def load_catalog_index(catalog_path: Path) -> CatalogIndex:
    """Load 3-tier command names directly from bin-cli-catalog.json SSOT."""
    if not catalog_path.is_file():
        raise ValueError(f"Catalog file not found: {catalog_path}")
    try:
        raw = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid catalog JSON at {catalog_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("Catalog root must be a JSON object")
    return CatalogIndex(
        self_cmds=_extract_command_set(raw, "commands"),
        oss_cmds=_extract_command_set(raw, "oss_commands"),
        builtin_cmds=_extract_command_set(raw, "builtin_commands"),
    )


def unwrap_command_string(raw_command: str) -> str:
    """Unwrap double-encoded JSON strings emitted by Antigravity transcript logs."""
    stripped = raw_command.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        try:
            decoded = json.loads(stripped)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            pass
    return raw_command


def _strip_heredocs(text: str) -> str:
    """Drop heredoc bodies so embedded scripts are not misparsed as outer shell pipelines."""
    lines = text.splitlines()
    kept: list[str] = []
    delimiter: str | None = None
    heredoc_re = re.compile(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?")
    for line in lines:
        if delimiter is not None:
            if line.strip() == delimiter:
                delimiter = None
            continue
        kept.append(line)
        match = heredoc_re.search(line)
        if match:
            delimiter = match.group(1)
    return "\n".join(kept)


def _fallback_tokenize(cleaned: str) -> list[str]:
    tokens: list[str] = []
    for chunk in _FALLBACK_SPLIT_PATTERN.split(cleaned):
        for position, part in enumerate(chunk.split("|")):
            if position > 0:
                tokens.append("|")
            tokens.extend(_FALLBACK_WORD_PATTERN.findall(part))
        tokens.append(";")
    return tokens


def _tokenize_shell(command_text: str) -> list[str]:
    """Tokenize a shell command preserving operators; fall back cleanly on unclosed quotes."""
    no_trunc = _TRUNCATED_MARKER_PATTERN.sub("", command_text)
    cleaned = _LINE_CONTINUATION_PATTERN.sub(" ", _strip_heredocs(no_trunc))
    try:
        lexer = shlex.shlex(cleaned, posix=True, punctuation_chars="|&;<>()\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        lexer.commenters = "#"
        return list(lexer)
    except ValueError:
        return _fallback_tokenize(cleaned)


def _normalize_command_name(token: str) -> str | None:
    """Normalize executable path token into a clean command basename or None if ignorable."""
    cleaned = token.strip().strip("'\"")
    if not cleaned or cleaned.endswith("/") or cleaned.startswith(("-", "$")) or "=" in cleaned:
        return None
    base = os.path.basename(cleaned)
    if not base or base in _STATEMENT_SKIP_KEYWORDS or base in _PREFIX_SKIP_KEYWORDS:
        return None
    if not re.match(r"^[A-Za-z][A-Za-z0-9._+-]*$", base):
        return None
    return base


def _extract_stage_command(stage_tokens: list[str]) -> str | None:
    """Extract the invoked command name from a single pipeline stage's token list."""
    skip_next = False
    for token in stage_tokens:
        if skip_next:
            skip_next = False
            continue
        if _REDIR_TOKEN_PATTERN.match(token):
            skip_next = "&" not in token
            continue
        if token in _STATEMENT_SKIP_KEYWORDS:
            return None
        if token in _PREFIX_SKIP_KEYWORDS or _ENV_ASSIGN_PATTERN.match(token):
            continue
        return _normalize_command_name(token)
    return None


def parse_shell_pipelines(raw_command: str) -> list[list[str]]:
    """Parse raw shell command text into a list of pipelines, each a list of stage commands."""
    unwrapped = unwrap_command_string(raw_command)
    tokens = _tokenize_shell(unwrapped)
    pipelines: list[list[str]] = []
    current_pipeline: list[list[str]] = []
    current_stage: list[str] = []

    def _flush_pipeline() -> None:
        if current_stage:
            current_pipeline.append(list(current_stage))
            current_stage.clear()
        if current_pipeline:
            stages = [cmd for stage in current_pipeline if (cmd := _extract_stage_command(stage))]
            if stages:
                pipelines.append(stages)
            current_pipeline.clear()

    for token in tokens:
        if token in _CHAIN_SPLIT_TOKENS:
            _flush_pipeline()
        elif token == "|":
            if current_stage:
                current_pipeline.append(list(current_stage))
                current_stage.clear()
        else:
            current_stage.append(token)
    _flush_pipeline()
    return pipelines


def classify_pipeline_stages(
    stages: list[str],
    catalog_index: CatalogIndex,
) -> dict[str, Any]:
    """Classify every stage in one pipeline against the 3-tier SSOT catalog."""
    tiers = {"self": 0, "oss": 0, "builtin": 0, "unregistered": 0}
    unregistered: list[str] = []
    for stage in stages:
        tier = catalog_index.classify(stage)
        tiers[tier] += 1
        if tier == "unregistered" and stage not in unregistered:
            unregistered.append(stage)
    return {
        "pipeline_stages": list(stages),
        "stage_tiers": tiers,
        "pipe_depth": len(stages),
        "escaped_catalog": bool(unregistered),
        "unregistered_tools": unregistered,
    }
