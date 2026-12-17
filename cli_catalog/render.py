# ---
# title: cli-catalog-render
# description: cli-catalog 사람용 6절 텍스트 렌더러 및 RFC 8259 JSON·NDJSON 표준 5키 파이프 봉투 직렬화기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] 사람 중심 터미널 출력(장식 배너·이모지 없는 6절 구조)과 기계 중심 파이프 출력(표준 5키 JSON 봉투·NDJSON)을
#   순수 렌더러 모듈로 분리해 NO_COLOR 청결성과 JSON Schema 2020-12 준수를 보장한다.
#   참고 표준: RFC 8259, NDJSON, clig.dev, docs/cli-standards/03-unified-help-and-io-spec.md.
# [동작] 입력: 명령명·판정·요약·항목 목록 또는 도메인 레코드 →
#   처리: text/json/ndjson 형식에 맞춰 순수 문자열로 직렬화 →
#   출력: UTF-8 문자열(부수효과 0건).
# [확인] tests/test_cli_catalog.py, cli-audit cli-catalog --strict --help-contract 통과.
# [한계] ANSI 색상은 의도적으로 사용하지 않아 NO_COLOR=1과 파이프 환경에서 일관된 평문을 유지한다.

"""Pure text, JSON envelope, and NDJSON renderers for cli_catalog."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from cli_catalog.models import (
    SCHEMA_VERSION,
    BuiltinCommandEntry,
    CatalogSpec,
    OssCommandEntry,
    SelfCommandEntry,
)


def render_pipe_envelope(
    *,
    command: str,
    verdict: str,
    summary: dict[str, Any],
    items: list[dict[str, Any]],
    output_format: str,
) -> str:
    """Render canonical 5-key RFC 8259 JSON envelope or NDJSON lines."""
    if output_format == "ndjson":
        lines = [
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "tool": "cli-catalog",
                    "command": command,
                    "verdict": verdict,
                    **item,
                },
                ensure_ascii=False,
            )
            for item in items
        ]
        return "\n".join(lines)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "cli-catalog",
        "command": command,
        "verdict": verdict,
        "summary": summary,
        "items": items,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def emit_pipe_envelope(
    *,
    command: str,
    verdict: str,
    summary: dict[str, Any],
    items: list[dict[str, Any]],
    output_format: str,
    stream: TextIO | None = None,
) -> None:
    """Stream NDJSON records line-by-line with flush=True or emit RFC 8259 JSON envelope."""
    target_stream = sys.stdout if stream is None else stream
    if output_format == "ndjson":
        for item in items:
            record = {
                "schema_version": SCHEMA_VERSION,
                "tool": "cli-catalog",
                "command": command,
                "verdict": verdict,
                **item,
            }
            print(json.dumps(record, ensure_ascii=False), file=target_stream, flush=True)
        return
    print(
        render_pipe_envelope(
            command=command,
            verdict=verdict,
            summary=summary,
            items=items,
            output_format="json",
        ),
        file=target_stream,
    )


def render_error_envelope(
    *,
    command: str,
    code: str,
    message: str,
    target: str | None,
    fix: str,
) -> str:
    """Render structured AE-04 actionable error JSON envelope."""
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "cli-catalog",
        "command": command,
        "verdict": "FAIL",
        "error": {
            "code": code,
            "message": message,
            "target": target,
            "fix": fix,
        },
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_list_text(items: list[dict[str, Any]], kind: str) -> str:
    """Render clean plain-text command table separating github-repo, oss-bundle, and os-builtin."""
    if not items:
        return f"No commands matched filter (kind={kind})."
    name_width = max(len(str(item["cmd"])) for item in items)
    origin_width = max(len(str(item.get("origin", item["kind"]))) for item in items)
    domain_width = max(len(str(item["domain"])) for item in items)
    header = f"{'COMMAND':<{name_width}}  {'KIND':<7}  {'ORIGIN':<{origin_width}}  {'DOMAIN':<{domain_width}}  SUMMARY"
    lines = [header, "-" * len(header)]
    for item in items:
        origin = str(item.get("origin", item["kind"]))
        lines.append(
            f"{str(item['cmd']):<{name_width}}  {str(item['kind']):<7}  {origin:<{origin_width}}  "
            f"{str(item['domain']):<{domain_width}}  {item['summary']}"
        )
    lines.append(f"\nTotal: {len(items)} command(s)")
    return "\n".join(lines)


def render_show_text(entries: list[SelfCommandEntry | OssCommandEntry | BuiltinCommandEntry], catalog: CatalogSpec) -> str:
    """Render detailed 6-section specification view for one or more commands."""
    blocks: list[str] = []
    for entry in entries:
        if isinstance(entry, SelfCommandEntry):
            blocks.append(_render_self_entry_text(entry, catalog))
        elif isinstance(entry, BuiltinCommandEntry):
            blocks.append(
                "\n".join(
                    [
                        f"{entry.command_name} — {entry.summary}",
                        f"  Kind   : builtin ({entry.scope})",
                        "  Origin : os-builtin (not symlinked in ~/githubs/bin)",
                        f"  Domain : {entry.domain}",
                    ]
                )
            )
        else:
            blocks.append(
                "\n".join(
                    [
                        f"{entry.command_name} — {entry.summary}",
                        "  Kind   : oss (pinned bundle)",
                        f"  Origin : {entry.origin}",
                        f"  Domain : {entry.domain}",
                    ]
                )
            )
    return "\n\n".join(blocks)


def _render_self_entry_text(entry: SelfCommandEntry, catalog: CatalogSpec) -> str:
    lines = [
        f"{entry.command_name} — {entry.summary}",
        "",
        "Usage:",
        f"  {entry.usage}",
        "",
        "Examples:",
    ]
    for example in entry.examples:
        lines.append(f"  {example}")
    if entry.subcommands:
        lines.extend(["", "Commands:", f"  {', '.join(entry.subcommands)}"])
    lines.extend(
        [
            "",
            "Contract:",
            f"  Repo         : {entry.repo}",
            f"  Entrypoint   : {entry.entrypoint} ({entry.language})",
            f"  Domain       : {entry.domain}",
            f"  Formats      : {', '.join(entry.formats)}",
            f"  Stdin Flag   : {entry.stdin_flag or 'none'}",
            f"  Stdin Types  : {', '.join(entry.stdin_types)}",
            f"  Stdout Types : {', '.join(entry.stdout_types)}",
            f"  Pipe Probe   : {entry.command_name} {entry.pipe_probe}",
            "",
            "Exit Codes:",
        ]
    )
    for code, description in catalog.exit_codes.items():
        lines.append(f"  {code:<4} {description}")
    if entry.migration_notes:
        lines.extend(["", f"Migration Note: {entry.migration_notes}"])
    return "\n".join(lines)


def render_pipes_text(pipe_data: dict[str, Any]) -> str:
    """Render pipe compatibility map and verified copy-paste recipes."""
    lines: list[str] = []
    command_name = pipe_data.get("command")
    if command_name:
        lines.append(f"Pipe Compatibility for: {command_name}")
        upstream = pipe_data.get("upstream", [])
        downstream = pipe_data.get("downstream", [])
        lines.append("")
        lines.append("Upstream Producers (can pipe INTO this command):")
        if upstream:
            for item in upstream:
                lines.append(f"  - {item['cmd']} [{', '.join(item['shared_types'])}] — {item['summary']}")
        else:
            lines.append("  (none)")
        lines.append("")
        lines.append("Downstream Consumers (can receive pipe FROM this command):")
        if downstream:
            for item in downstream:
                flag_note = f" via {item['stdin_flag']}" if item.get("stdin_flag") else ""
                lines.append(f"  - {item['cmd']}{flag_note} [{', '.join(item['shared_types'])}] — {item['summary']}")
        else:
            lines.append("  (none)")
        lines.append("")
    lines.append("Verified Pipe Recipes:")
    recipes = pipe_data.get("recipes", [])
    if not recipes:
        lines.append("  (no curated recipes referencing this command)")
    for recipe in recipes:
        lines.append(f"  [{recipe['id']}] {recipe['title']} ({recipe['data_type']})")
        lines.append(f"    {recipe['pipeline']}")
    return "\n".join(lines)


def render_verify_text(verdict: str, summary: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    """Render human-readable catalog verification report."""
    lines = [
        f"Catalog Verification: {verdict}",
        f"  Catalog       : {summary['catalog']}",
        f"  Self Commands : {summary.get('self_commands', 0)}",
        f"  OSS Commands  : {summary.get('oss_commands', 0)}",
        f"  Errors        : {summary['errors']}",
        f"  Warnings      : {summary['warnings']}",
    ]
    if findings:
        lines.append("")
        lines.append("Findings:")
        for finding in findings:
            lines.append(f"  [{finding['severity']}] {finding['code']} ({finding['target']}): {finding['message']}")
    return "\n".join(lines)
