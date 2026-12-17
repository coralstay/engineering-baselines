# ---
# title: cli-catalog-queries
# description: 선언적 카탈로그 순수 질의·필터·파이프 호환 매칭·bin 심볼릭 링크 정합성 검증기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] list·show·pipes·schema·verify 5개 읽기 전용 하위 명령어의 도메인 계산을 입출력·렌더링에서
#   분리해 부수효과 없는 순수 함수로 테스트하고 파이프 호환성을 결정론적으로 산출한다.
#   참고 표준: docs/cli-standards/03-unified-help-and-io-spec.md, AE-05 (결정론적 정렬).
# [동작] 입력: CatalogSpec · 필터 조건 · 선택적 bin 디렉터리 →
#   처리: 명령 필터링, stdin/stdout 타입 교차 매칭, 카탈로그 vs bin/ 심볼릭 링크 차집합 검증 →
#   출력: 결정론적 정렬된 질의 결과 dict 목록 및 검증 판정.
# [확인] tests/test_cli_catalog.py, arch-fitness.py --strict, ruff check, source-header lint --strict 통과.
# [한계] 실제 프로세스 실행 검증은 cli-audit의 역할이며 본 모듈은 정적 카탈로그와 심볼릭 링크만 대조한다.

"""Pure query, pipe-compatibility, and bin parity functions for cli_catalog."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, TextIO

from cli_catalog.models import (
    SCHEMA_FILE_MAP,
    BuiltinCommandEntry,
    CatalogSpec,
    OssCommandEntry,
    SelfCommandEntry,
    validate_catalog_dict,
)


def _matches_self_filters(
    entry: SelfCommandEntry,
    domain: str | None,
    stdin_type: str | None,
    stdout_type: str | None,
) -> bool:
    if domain and entry.domain != domain:
        return False
    if stdin_type and stdin_type not in entry.stdin_types:
        return False
    return not (stdout_type and stdout_type not in entry.stdout_types)


_KIND_SORT_ORDER: dict[str, int] = {"self": 0, "oss": 1, "builtin": 2}


def _collect_simple_entries(
    entries: tuple[OssCommandEntry, ...] | tuple[BuiltinCommandEntry, ...],
    domain: str | None,
) -> list[dict[str, Any]]:
    return [entry.to_dict() for entry in entries if not domain or entry.domain == domain]


def list_catalog_commands(
    catalog: CatalogSpec,
    *,
    kind: str = "self",
    domain: str | None = None,
    stdin_type: str | None = None,
    stdout_type: str | None = None,
) -> list[dict[str, Any]]:
    """Filter and return deterministically sorted catalog command dictionaries."""
    items: list[dict[str, Any]] = []
    if kind in ("self", "all"):
        items.extend(
            entry.to_dict()
            for entry in catalog.commands
            if _matches_self_filters(entry, domain, stdin_type, stdout_type)
        )
    has_pipe_filter = bool(stdin_type or stdout_type)
    if not has_pipe_filter and kind in ("oss", "all"):
        items.extend(_collect_simple_entries(catalog.oss_commands, domain))
    if not has_pipe_filter and kind in ("builtin", "all"):
        items.extend(_collect_simple_entries(catalog.builtin_commands, domain))
    items.sort(key=lambda record: (_KIND_SORT_ORDER.get(str(record["kind"]), 9), str(record["cmd"])))
    return items


def find_command_entry(
    catalog: CatalogSpec,
    command_name: str,
) -> SelfCommandEntry | OssCommandEntry | BuiltinCommandEntry | None:
    """Look up a single command by exact name across self-made, @oss, and OS builtin entries."""
    for entry in catalog.commands:
        if entry.command_name == command_name:
            return entry
    for oss_entry in catalog.oss_commands:
        if oss_entry.command_name == command_name:
            return oss_entry
    for builtin_entry in catalog.builtin_commands:
        if builtin_entry.command_name == command_name:
            return builtin_entry
    return None


def _find_upstream_producers(catalog: CatalogSpec, target: SelfCommandEntry) -> list[dict[str, Any]]:
    target_stdin = {item for item in target.stdin_types if item != "none"}
    if not target_stdin:
        return []
    return [
        {
            "cmd": other.command_name,
            "shared_types": sorted(target_stdin & set(other.stdout_types)),
            "summary": other.summary,
        }
        for other in catalog.commands
        if other.command_name != target.command_name and (target_stdin & set(other.stdout_types))
    ]


def _find_downstream_consumers(catalog: CatalogSpec, target: SelfCommandEntry) -> list[dict[str, Any]]:
    target_stdout = {item for item in target.stdout_types if item != "none"}
    if not target_stdout:
        return []
    return [
        {
            "cmd": other.command_name,
            "shared_types": sorted(target_stdout & set(other.stdin_types)),
            "stdin_flag": other.stdin_flag,
            "summary": other.summary,
        }
        for other in catalog.commands
        if other.command_name != target.command_name and (target_stdout & set(other.stdin_types))
    ]


def compute_pipe_compatibility(
    catalog: CatalogSpec,
    command_name: str | None = None,
) -> dict[str, Any]:
    """Compute curated pipe recipes plus upstream/downstream type-compatible neighbors."""
    recipes = [
        recipe.to_dict()
        for recipe in catalog.pipe_recipes
        if command_name is None or command_name in recipe.commands
    ]
    if command_name is None:
        return {"command": None, "upstream": [], "downstream": [], "recipes": recipes}
    target = find_command_entry(catalog, command_name)
    if not isinstance(target, SelfCommandEntry):
        return {"command": command_name, "upstream": [], "downstream": [], "recipes": recipes}
    return {
        "command": target.command_name,
        "upstream": _find_upstream_producers(catalog, target),
        "downstream": _find_downstream_consumers(catalog, target),
        "recipes": recipes,
    }


def load_schema_document(schemas_dir: Path, schema_name: str) -> dict[str, Any]:
    """Read one official JSON Schema 2020-12 file by logical key."""
    filename = SCHEMA_FILE_MAP.get(schema_name)
    if filename is None:
        valid_names = ", ".join(sorted(SCHEMA_FILE_MAP))
        raise ValueError(f"Unknown schema {schema_name!r} (expected one of: {valid_names})")
    schema_path = schemas_dir / filename
    try:
        parsed = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as read_error:
        raise ValueError(f"Failed to read schema {schema_path}: {read_error}") from read_error
    if not isinstance(parsed, dict):
        raise ValueError(f"Schema root must be a JSON object: {schema_path}")
    return parsed


def _scan_bin_symlinks(bin_dir: Path) -> set[str]:
    names: set[str] = set()
    for entry in bin_dir.iterdir():
        if entry.name.startswith(".") or entry.name.endswith(".bak"):
            continue
        if entry.is_symlink() or (entry.is_file() and os.access(entry, os.X_OK)):
            names.add(entry.name)
    return names


def _check_required_schema_files(schemas_dir: Path | None) -> list[dict[str, Any]]:
    if schemas_dir is None:
        return []
    findings: list[dict[str, Any]] = []
    for schema_key, filename in sorted(SCHEMA_FILE_MAP.items()):
        schema_file = schemas_dir / filename
        if not schema_file.is_file():
            findings.append({
                "code": "MISSING_SCHEMA",
                "severity": "FAIL",
                "target": str(schema_file),
                "message": f"Missing schema file for {schema_key}",
            })
    return findings


def _build_verify_summary(
    catalog_path: Path,
    raw_data: object,
    findings: list[dict[str, Any]],
) -> tuple[str, dict[str, Any]]:
    fail_count = sum(1 for item in findings if item["severity"] == "FAIL")
    warn_count = sum(1 for item in findings if item["severity"] == "WARN")
    verdict = "FAIL" if fail_count else ("WARN" if warn_count else "PASS")
    summary = {
        "catalog": str(catalog_path),
        "self_commands": len(raw_data.get("commands", [])) if isinstance(raw_data, dict) else 0,
        "oss_commands": len(raw_data.get("oss_commands", [])) if isinstance(raw_data, dict) else 0,
        "errors": fail_count,
        "warnings": warn_count,
    }
    return verdict, summary


def verify_catalog_integrity(
    catalog_path: Path,
    *,
    bin_dir: Path | None = None,
    schemas_dir: Path | None = None,
) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    """Verify catalog schema integrity, schema files presence, and optional ~/githubs/bin parity."""
    try:
        raw_data = json.loads(catalog_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as read_error:
        failure = {"code": "CATALOG_UNREADABLE", "severity": "FAIL", "target": str(catalog_path), "message": str(read_error)}
        return "FAIL", {"catalog": str(catalog_path), "errors": 1, "warnings": 0}, [failure]

    findings = [
        {"code": "SCHEMA_VIOLATION", "severity": "FAIL", "target": str(catalog_path), "message": issue}
        for issue in validate_catalog_dict(raw_data)
    ]
    findings.extend(_check_required_schema_files(schemas_dir))
    if bin_dir is not None and not findings:
        findings.extend(_verify_bin_directory_parity(raw_data, bin_dir))

    verdict, summary = _build_verify_summary(catalog_path, raw_data, findings)
    return verdict, summary, findings


def _extract_command_name_from_record(record: dict[str, Any]) -> str | None:
    if record.get("provider") == "prereq":
        return None
    keys: tuple[str, ...] = ("cmd", "target") if "schema_version" in record else ("cmd", "command", "target")
    for candidate_key in keys:
        value = record.get(candidate_key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_from_json_root(parsed: object) -> list[str] | None:
    if not isinstance(parsed, dict):
        return None
    entries = parsed.get("items")
    if isinstance(entries, list):
        names = [
            name
            for item in entries
            if isinstance(item, dict) and item.get("provider") != "prereq"
            for name in (_extract_command_name_from_record(item),)
            if name
        ]
        return list(dict.fromkeys(names))
    single = _extract_command_name_from_record(parsed)
    return [single] if single else []


def _parse_stdin_line(line: str) -> str | None:
    if not line:
        return None
    if not line.startswith("{"):
        return line
    parsed_line = json.loads(line)
    return _extract_command_name_from_record(parsed_line) if isinstance(parsed_line, dict) else None


def parse_stdin_command_names(raw_text: str) -> list[str]:
    """Parse command names from plain lines, AE-01 JSON envelopes, or NDJSON streams."""
    stripped = raw_text.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        extracted = _extract_from_json_root(parsed)
        if extracted is not None:
            return extracted
    collected = [
        name
        for raw_line in raw_text.splitlines()
        for name in (_parse_stdin_line(raw_line.strip()),)
        if name is not None
    ]
    return list(dict.fromkeys(collected))


def read_stdin_command_names(stdin_stream: TextIO, *, max_bytes: int = 2 * 1024 * 1024) -> list[str]:
    """Read bounded command names from stdin for `--from-stdin` pipe composition."""
    chunks: list[str] = []
    total_bytes = 0
    while True:
        chunk = stdin_stream.read(65536)
        if not chunk:
            break
        if "\x00" in chunk:
            raise ValueError("--from-stdin contains NUL byte")
        total_bytes += len(chunk.encode("utf-8", errors="surrogatepass"))
        if total_bytes > max_bytes:
            raise ValueError(f"--from-stdin exceeds {max_bytes} bytes limit")
        chunks.append(chunk)
    try:
        names = parse_stdin_command_names("".join(chunks))
    except json.JSONDecodeError as decode_error:
        raise ValueError(f"Invalid JSON/NDJSON on --from-stdin: {decode_error.msg}") from decode_error
    if any("\x00" in name for name in names):
        raise ValueError("--from-stdin contains NUL byte")
    return names


def _verify_bin_directory_parity(raw_data: dict[str, Any], bin_dir: Path) -> list[dict[str, Any]]:
    if not bin_dir.is_dir():
        return [{"code": "BIN_DIR_MISSING", "severity": "FAIL", "target": str(bin_dir), "message": "bin directory does not exist"}]
    catalog_self = {str(item["cmd"]) for item in raw_data.get("commands", [])}
    catalog_oss = {str(item["cmd"]) for item in raw_data.get("oss_commands", [])}
    catalog_all = catalog_self | catalog_oss
    actual_links = _scan_bin_symlinks(bin_dir)
    findings: list[dict[str, Any]] = []
    for missing_in_catalog in sorted(actual_links - catalog_all):
        findings.append({
            "code": "UNCATALOGED_BIN_COMMAND",
            "severity": "FAIL",
            "target": str(bin_dir / missing_in_catalog),
            "cmd": missing_in_catalog,
            "message": f"Command exists in {bin_dir} but is missing from bin-cli-catalog.json",
        })
    for missing_in_bin in sorted(catalog_all - actual_links):
        findings.append({
            "code": "MISSING_BIN_SYMLINK",
            "severity": "FAIL",
            "target": str(bin_dir / missing_in_bin),
            "cmd": missing_in_bin,
            "message": f"Command is declared in bin-cli-catalog.json but missing from {bin_dir}",
        })
    return findings
