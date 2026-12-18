# ---
# title: cli-catalog-models
# description: 선언적 명령 카탈로그 불변 도메인 모델 · 로더 · JSON Schema 2020-12 계약 검증기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] bin-cli-catalog.json의 구조적 드리프트(필수 키 누락·중복 명령명·미등록 파이프 타입·잘못된 언어값)를
#   외부 패키지 없이 표준 라이브러리만으로 결정론적 검증하고 불변 값 객체로 파싱하기 위해 분리한다.
#   참고 표준: RFC 8259 (JSON), JSON Schema Draft 2020-12, docs/cli-standards/03-unified-help-and-io-spec.md.
# [동작] 입력: bin-cli-catalog.json 경로 또는 원시 dict →
#   처리: 스키마 필수 키·타입·허용 언어·파이프 타입 참조 무결성 검증 및 불변 CatalogSpec 생성 →
#   출력: CatalogSpec 불변 객체 또는 검증 오류 메시지 목록.
# [확인] tests/test_cli_catalog.py, arch-fitness.py --strict, ruff check, source-header lint --strict 통과.
# [한계] JSON Schema 2020-12 전체 문법 엔진이 아니라 cli-catalog.v1.schema.json 규약에 맞춘 결정론적 검증기다.

"""Immutable domain models, loader, and schema validator for bin-cli-catalog.json."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CLI_CATALOG_VERSION = "1.0.0"
SCHEMA_VERSION = 1
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG_PATH = REPO_ROOT / "catalog" / "bin-cli-catalog.json"
DEFAULT_SCHEMAS_DIR = REPO_ROOT / "schemas"
DEFAULT_WORKSPACE_BIN_DIR = REPO_ROOT.parent.parent / "bin"

ALLOWED_LANGUAGES: frozenset[str] = frozenset({"python", "java", "posix-sh"})
ALLOWED_FORMATS: frozenset[str] = frozenset({"text", "json", "ndjson"})
REQUIRED_ROOT_KEYS: tuple[str, ...] = (
    "schema_version",
    "catalog_version",
    "standard_refs",
    "common_verbs",
    "common_options",
    "exit_codes",
    "pipe_types",
    "commands",
    "oss_commands",
    "pipe_recipes",
)
REQUIRED_SELF_COMMAND_KEYS: tuple[str, ...] = (
    "cmd",
    "kind",
    "repo",
    "entrypoint",
    "language",
    "domain",
    "summary",
    "usage",
    "subcommands",
    "formats",
    "stdin_flag",
    "stdin_types",
    "stdout_types",
    "pipe_probe",
    "examples",
)
SCHEMA_FILE_MAP: dict[str, str] = {
    "envelope": "cli-envelope.v1.schema.json",
    "ndjson": "cli-ndjson-record.v1.schema.json",
    "error": "cli-error.v1.schema.json",
    "catalog": "cli-catalog.v1.schema.json",
    "turn_snapshot": "cli-turn-snapshot.v1.schema.json",
}


@dataclass(frozen=True)
class SelfCommandEntry:
    """Declarative specification for one self-made ~/githubs/bin command."""

    command_name: str
    repo: str
    entrypoint: str
    language: str
    domain: str
    summary: str
    usage: str
    subcommands: tuple[str, ...]
    formats: tuple[str, ...]
    stdin_flag: str | None
    stdin_types: tuple[str, ...]
    stdout_types: tuple[str, ...]
    pipe_probe: str
    examples: tuple[str, ...]
    migration_notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize into canonical JSON-compatible dictionary."""
        return {
            "cmd": self.command_name,
            "kind": "self",
            "origin": "github-repo",
            "repo": self.repo,
            "entrypoint": self.entrypoint,
            "path": f"{self.repo}/{self.entrypoint}",
            "language": self.language,
            "domain": self.domain,
            "summary": self.summary,
            "usage": self.usage,
            "subcommands": list(self.subcommands),
            "formats": list(self.formats),
            "stdin_flag": self.stdin_flag,
            "stdin_types": list(self.stdin_types),
            "stdout_types": list(self.stdout_types),
            "pipe_probe": self.pipe_probe,
            "examples": list(self.examples),
            "migration_notes": self.migration_notes,
        }


@dataclass(frozen=True)
class OssCommandEntry:
    """Summary entry for a pinned @oss bundled ~/githubs/bin command."""

    command_name: str
    domain: str
    summary: str
    origin: str = "oss-bundle"

    def to_dict(self) -> dict[str, Any]:
        """Serialize into canonical JSON-compatible dictionary."""
        return {
            "cmd": self.command_name,
            "kind": "oss",
            "origin": self.origin,
            "domain": self.domain,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class BuiltinCommandEntry:
    """Summary entry for a POSIX shell built-in or macOS core OS command."""

    command_name: str
    scope: str
    domain: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize into canonical JSON-compatible dictionary."""
        return {
            "cmd": self.command_name,
            "kind": "builtin",
            "origin": "os-builtin",
            "scope": self.scope,
            "domain": self.domain,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class PipeRecipeEntry:
    """Verified cross-CLI POSIX pipe composition recipe."""

    recipe_id: str
    title: str
    pipeline: str
    commands: tuple[str, ...]
    data_type: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize into canonical JSON-compatible dictionary."""
        return {
            "id": self.recipe_id,
            "title": self.title,
            "pipeline": self.pipeline,
            "commands": list(self.commands),
            "data_type": self.data_type,
        }


@dataclass(frozen=True)
class CatalogSpec:
    """Validated immutable representation of bin-cli-catalog.json."""

    schema_version: int
    catalog_version: str
    standard_refs: dict[str, Any]
    common_verbs: dict[str, str]
    common_options: dict[str, str]
    exit_codes: dict[str, str]
    pipe_types: dict[str, str]
    commands: tuple[SelfCommandEntry, ...]
    oss_commands: tuple[OssCommandEntry, ...]
    pipe_recipes: tuple[PipeRecipeEntry, ...]
    builtin_commands: tuple[BuiltinCommandEntry, ...] = ()


def _is_non_empty_string(candidate: object) -> bool:
    return isinstance(candidate, str) and bool(candidate.strip())


def _is_string_list(candidate: object) -> bool:
    return isinstance(candidate, list) and all(isinstance(item, str) for item in candidate)


def _validate_command_identity(
    entry: dict[str, Any],
    position: int,
    seen_names: set[str],
) -> list[str]:
    issues: list[str] = []
    command_name = entry.get("cmd")
    if not _is_non_empty_string(command_name):
        issues.append(f"commands[{position}].cmd must be a non-empty string")
    elif str(command_name) in seen_names:
        issues.append(f"duplicate command name: {command_name}")
    else:
        seen_names.add(str(command_name))
    if entry.get("kind") != "self":
        issues.append(f"commands[{position}].kind must be 'self'")
    if entry.get("language") not in ALLOWED_LANGUAGES:
        issues.append(f"commands[{position}].language invalid: {entry.get('language')!r}")
    return issues


def _validate_self_command_entry(
    entry: object,
    position: int,
    known_pipe_types: set[str],
    seen_names: set[str],
) -> list[str]:
    if not isinstance(entry, dict):
        return [f"commands[{position}] must be a JSON object"]
    missing = [key for key in REQUIRED_SELF_COMMAND_KEYS if key not in entry]
    if missing:
        return [f"commands[{position}] missing keys: {', '.join(missing)}"]
    issues = _validate_command_identity(entry, position, seen_names)
    formats = entry.get("formats")
    if not isinstance(formats, list) or not formats or any(item not in ALLOWED_FORMATS for item in formats):
        issues.append(f"commands[{position}].formats must contain valid format tokens")
    issues.extend(_validate_pipe_type_refs(entry, position, known_pipe_types))
    return issues


def _validate_pipe_type_refs(
    entry: dict[str, Any],
    position: int,
    known_pipe_types: set[str],
) -> list[str]:
    issues: list[str] = []
    for field_name in ("stdin_types", "stdout_types"):
        raw_types = entry.get(field_name)
        if not _is_string_list(raw_types):
            issues.append(f"commands[{position}].{field_name} must be a list of strings")
            continue
        for type_name in raw_types:
            if known_pipe_types and type_name not in known_pipe_types:
                issues.append(f"commands[{position}].{field_name} references unknown pipe type: {type_name}")
    if not _is_non_empty_string(entry.get("pipe_probe")):
        issues.append(f"commands[{position}].pipe_probe must be a non-empty string")
    examples = entry.get("examples")
    if not isinstance(examples, list) or not examples or not all(_is_non_empty_string(item) for item in examples):
        issues.append(f"commands[{position}].examples must contain at least one example")
    return issues


def _validate_oss_entries(
    raw_oss: object,
    seen_names: set[str],
) -> list[str]:
    if not isinstance(raw_oss, list):
        return ["oss_commands must be a JSON array"]
    issues: list[str] = []
    for position, entry in enumerate(raw_oss):
        if not isinstance(entry, dict):
            issues.append(f"oss_commands[{position}] must be a JSON object")
            continue
        command_name = entry.get("cmd")
        if not _is_non_empty_string(command_name):
            issues.append(f"oss_commands[{position}].cmd must be a non-empty string")
        elif str(command_name) in seen_names:
            issues.append(f"duplicate command name across self/oss: {command_name}")
        else:
            seen_names.add(str(command_name))
        if entry.get("kind") != "oss":
            issues.append(f"oss_commands[{position}].kind must be 'oss'")
    return issues


def _validate_commands_array(
    raw_commands: object,
    known_pipe_types: set[str],
    seen_names: set[str],
) -> list[str]:
    if not isinstance(raw_commands, list) or not raw_commands:
        return ["commands must be a non-empty JSON array"]
    issues: list[str] = []
    for position, entry in enumerate(raw_commands):
        issues.extend(_validate_self_command_entry(entry, position, known_pipe_types, seen_names))
    return issues


def validate_catalog_dict(raw_data: object) -> list[str]:
    """Validate raw parsed JSON against cli-catalog.v1.schema.json contract."""
    if not isinstance(raw_data, dict):
        return ["catalog root must be a JSON object"]
    missing_root = [key for key in REQUIRED_ROOT_KEYS if key not in raw_data]
    if missing_root:
        return [f"missing root keys: {', '.join(missing_root)}"]
    issues: list[str] = []
    version_value = raw_data.get("schema_version")
    if type(version_value) is not int or version_value != SCHEMA_VERSION:
        issues.append(f"schema_version must be integer {SCHEMA_VERSION}")
    pipe_types_raw = raw_data.get("pipe_types")
    known_pipe_types = set(pipe_types_raw.keys()) if isinstance(pipe_types_raw, dict) else set()
    seen_names: set[str] = set()
    issues.extend(_validate_commands_array(raw_data.get("commands"), known_pipe_types, seen_names))
    issues.extend(_validate_oss_entries(raw_data.get("oss_commands"), seen_names))
    if not isinstance(raw_data.get("pipe_recipes"), list):
        issues.append("pipe_recipes must be a JSON array")
    return issues


def _build_self_entry(raw: dict[str, Any]) -> SelfCommandEntry:
    return SelfCommandEntry(
        command_name=str(raw["cmd"]),
        repo=str(raw["repo"]),
        entrypoint=str(raw["entrypoint"]),
        language=str(raw["language"]),
        domain=str(raw["domain"]),
        summary=str(raw["summary"]),
        usage=str(raw["usage"]),
        subcommands=tuple(str(item) for item in raw["subcommands"]),
        formats=tuple(str(item) for item in raw["formats"]),
        stdin_flag=None if raw["stdin_flag"] is None else str(raw["stdin_flag"]),
        stdin_types=tuple(str(item) for item in raw["stdin_types"]),
        stdout_types=tuple(str(item) for item in raw["stdout_types"]),
        pipe_probe=str(raw["pipe_probe"]),
        examples=tuple(str(item) for item in raw["examples"]),
        migration_notes=str(raw.get("migration_notes", "")),
    )


def _build_oss_entry(raw: dict[str, Any]) -> OssCommandEntry:
    return OssCommandEntry(
        command_name=str(raw["cmd"]),
        domain=str(raw["domain"]),
        summary=str(raw["summary"]),
        origin=str(raw.get("origin", "oss-bundle")),
    )


def _build_builtin_entry(raw: dict[str, Any]) -> BuiltinCommandEntry:
    return BuiltinCommandEntry(
        command_name=str(raw["cmd"]),
        scope=str(raw.get("scope", "os-core")),
        domain=str(raw["domain"]),
        summary=str(raw["summary"]),
    )


def _build_recipe_entry(raw: dict[str, Any]) -> PipeRecipeEntry:
    return PipeRecipeEntry(
        recipe_id=str(raw.get("id", "")),
        title=str(raw.get("title", "")),
        pipeline=str(raw.get("pipeline", "")),
        commands=tuple(str(item) for item in raw.get("commands", ())),
        data_type=str(raw.get("data_type", "")),
    )


def load_catalog(catalog_path: Path = DEFAULT_CATALOG_PATH) -> CatalogSpec:
    """Load and validate bin-cli-catalog.json into an immutable CatalogSpec."""
    try:
        raw_text = catalog_path.read_text(encoding="utf-8")
    except OSError as read_error:
        raise ValueError(f"Unable to read catalog file {catalog_path}: {read_error}") from read_error
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as decode_error:
        raise ValueError(f"Invalid JSON in catalog {catalog_path}: {decode_error.msg}") from decode_error
    issues = validate_catalog_dict(parsed)
    if issues:
        raise ValueError(f"Catalog schema validation failed: {'; '.join(issues)}")
    self_entries = tuple(sorted((_build_self_entry(item) for item in parsed["commands"]), key=lambda item: item.command_name))
    oss_entries = tuple(sorted((_build_oss_entry(item) for item in parsed["oss_commands"]), key=lambda item: item.command_name))
    builtin_entries = tuple(sorted((_build_builtin_entry(item) for item in parsed.get("builtin_commands", ())), key=lambda item: item.command_name))
    recipes = tuple(_build_recipe_entry(item) for item in parsed["pipe_recipes"])
    return CatalogSpec(
        schema_version=int(parsed["schema_version"]),
        catalog_version=str(parsed["catalog_version"]),
        standard_refs=dict(parsed["standard_refs"]),
        common_verbs={str(key): str(value) for key, value in parsed["common_verbs"].items()},
        common_options={str(key): str(value) for key, value in parsed["common_options"].items()},
        exit_codes={str(key): str(value) for key, value in parsed["exit_codes"].items()},
        pipe_types={str(key): str(value) for key, value in parsed["pipe_types"].items()},
        commands=self_entries,
        oss_commands=oss_entries,
        pipe_recipes=recipes,
        builtin_commands=builtin_entries,
    )
