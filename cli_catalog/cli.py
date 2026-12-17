# ---
# title: cli-catalog-cli
# description: ~/githubs/bin 단일 정본 카탈로그 조회기 CLI 구동 어댑터 (표준 6절 도움말 레퍼런스 구현)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] ~/githubs/bin 아래 53종 명령의 규칙·옵션·파이프 입출력 타입·JSON Schema 2020-12를 한 곳에서
#   읽기 전용으로 조회·검증하고, 표준 6절 도움말 규약(CLI-08)의 기준 레퍼런스 구현을 제공한다.
#   참고 표준: POSIX.1-2024 §12.2, clig.dev, RFC 8259, docs/cli-standards/03-unified-help-and-io-spec.md.
# [동작] 입력: CLI 인자(list·show·pipes·schema·verify 및 공통 옵션) + 선택적 stdin 파이프(--from-stdin) →
#   처리: bin-cli-catalog.json 파싱·질의·검증 및 표준 텍스트/5키 JSON/NDJSON 직렬화 →
#   출력: stdout 본문 데이터, stderr 오류 진단, 종료 코드 0/1/2/130/141.
# [확인] tests/test_cli_catalog.py, cli-audit cli-catalog --strict --help-contract --pipe-probe "list --kind self --json",
#   arch-fitness.py --strict, ruff check, source-header lint --strict 통과.
# [한계] 읽기 전용 조회 및 정합성 검증 도구이며 대상 명령 실행이나 카탈로그 자동 쓰기를 수행하지 않는다.

"""Driving CLI adapter for cli-catalog (reference exemplar for unified 6-section help)."""

from __future__ import annotations

import argparse
import json
import sys
import threading
from collections.abc import Sequence
from pathlib import Path

from cli_catalog.models import (
    CLI_CATALOG_VERSION,
    DEFAULT_CATALOG_PATH,
    DEFAULT_SCHEMAS_DIR,
    DEFAULT_WORKSPACE_BIN_DIR,
    SCHEMA_FILE_MAP,
    CatalogSpec,
    load_catalog,
)
from cli_catalog.queries import (
    compute_pipe_compatibility,
    find_command_entry,
    list_catalog_commands,
    load_schema_document,
    read_stdin_command_names,
    verify_catalog_integrity,
)
from cli_catalog.render import (
    emit_pipe_envelope,
    render_error_envelope,
    render_list_text,
    render_pipe_envelope,
    render_pipes_text,
    render_show_text,
    render_verify_text,
)
from cli_runtime import SanitizingArgumentParser, run_cli_with_cancel_guards

_UNIFIED_HELP_TEXT = """cli-catalog — ~/githubs/bin 명령줄 도구 단일 정본 카탈로그·파이프 조합·JSON 스키마 조회기

Usage:
  cli-catalog <command> [options] [arguments...]

Examples:
  cli-catalog list --kind self
  cli-catalog show req-lint
  cli-catalog pipes work-order
  cli-catalog list --kind self --json | cli-audit --from-stdin --strict

Commands:
  list          자체 제작(self: github-repo)·@oss(oss)·운영체제 빌트인(builtin) 명령 구분 조회
  show          특정 명령의 사용법·입출력 파이프 타입·예시 상세 조회
  pipes         검증된 파이프 조합 레시피 및 상류·하류 호환 명령 탐색
  schema        공식 JSON Schema 2020-12 문서(envelope|ndjson|error|catalog) 출력
  verify        카탈로그 스키마 및 ~/githubs/bin 심볼릭 링크 정합성 검증

Options:
  -h, --help                 표준 6절 도움말을 출력하고 종료
  -V, --version              도구 이름과 버전(SemVer)을 한 줄로 출력
  --format text|json|ndjson  출력 형식 지정 (기본값: text)
  --json                     RFC 8259 JSON 파이프 봉투 출력 (--format json 단축)
  --from-stdin               표준 입력(일반 줄 · JSON 봉투 · NDJSON)에서 명령 이름 수신 (show 전용)
  --catalog PATH             사용자 지정 bin-cli-catalog.json 경로
  --strict                   verify 시 경고(WARN)도 실패(종료 코드 1)로 판정

Exit Codes:
  0    정상 완료 또는 검증 통과
  1    조회 대상 없음 또는 카탈로그 정합성 위반
  2    알 수 없는 옵션 · 인자 문법 오류 · 잘못된 입력
  130  사용자 인터럽트(SIGINT)
  141  하류 파이프 조기 종료(SIGPIPE)

Environment:
  NO_COLOR   비어 있지 않은 값 설정 시 ANSI/OSC 제어 시퀀스 출력 금지
"""


def _add_shared_options(parser: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    format_default = argparse.SUPPRESS if suppress_defaults else "text"
    bool_default = argparse.SUPPRESS if suppress_defaults else False
    path_default = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument(
        "--format",
        choices=("text", "json", "ndjson"),
        default=format_default,
        dest="output_format",
        help="출력 형식 지정 (text | json | ndjson)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=bool_default,
        dest="json_flag",
        help="RFC 8259 JSON 파이프 봉투 출력 (--format json 단축)",
    )
    parser.add_argument(
        "--catalog",
        type=Path,
        default=path_default,
        help="사용자 지정 bin-cli-catalog.json 경로",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build cli-catalog parser implementing the unified 6-section help contract."""
    parser = SanitizingArgumentParser(
        prog="cli-catalog",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-h", "--help", action="store_true", dest="show_help")
    parser.add_argument("-V", "--version", action="version", version=f"cli-catalog {CLI_CATALOG_VERSION}")
    _add_shared_options(parser, suppress_defaults=False)

    subparsers = parser.add_subparsers(dest="subcommand")

    list_parser = subparsers.add_parser("list", help="등록된 명령 목록 조회")
    list_parser.add_argument("--kind", choices=("self", "oss", "builtin", "all"), default="self", help="조회 범위 (self | oss | builtin | all)")
    list_parser.add_argument("--domain", default=None, help="도메인 필터 (governance, factory, docs 등)")
    list_parser.add_argument("--stdin-type", default=None, help="표준 입력 파이프 타입 필터")
    list_parser.add_argument("--stdout-type", default=None, help="표준 출력 파이프 타입 필터")
    _add_shared_options(list_parser, suppress_defaults=True)

    show_parser = subparsers.add_parser("show", help="명령 상세 명세 조회")
    show_parser.add_argument("commands", nargs="*", help="조회할 명령 이름")
    show_parser.add_argument("--from-stdin", action="store_true", help="표준 입력에서 명령 이름 목록 수신")
    _add_shared_options(show_parser, suppress_defaults=True)

    pipes_parser = subparsers.add_parser("pipes", help="파이프 레시피 및 호환 명령 탐색")
    pipes_parser.add_argument("command", nargs="?", default=None, help="특정 명령 기준 상류/하류 호환 조회")
    _add_shared_options(pipes_parser, suppress_defaults=True)

    schema_parser = subparsers.add_parser("schema", help="JSON Schema 2020-12 문서 출력")
    schema_parser.add_argument("name", nargs="?", choices=tuple(sorted(SCHEMA_FILE_MAP)), default=None, help="스키마 이름")
    _add_shared_options(schema_parser, suppress_defaults=True)

    verify_parser = subparsers.add_parser("verify", help="카탈로그 및 ~/githubs/bin 정합성 검증")
    verify_parser.add_argument("--bin-dir", type=Path, default=None, help="대조할 bin 디렉터리 경로")
    verify_parser.add_argument("--strict", action="store_true", help="WARN도 실패(exit 1)로 처리")
    _add_shared_options(verify_parser, suppress_defaults=True)

    return parser


def _resolve_output_format(parsed_args: argparse.Namespace) -> str:
    if getattr(parsed_args, "json_flag", False):
        return "json"
    return str(getattr(parsed_args, "output_format", "text"))


def _handle_list(catalog: CatalogSpec, parsed_args: argparse.Namespace, output_format: str) -> int:
    items = list_catalog_commands(
        catalog,
        kind=parsed_args.kind,
        domain=parsed_args.domain,
        stdin_type=parsed_args.stdin_type,
        stdout_type=parsed_args.stdout_type,
    )
    if output_format in ("json", "ndjson"):
        summary = {"count": len(items), "kind": parsed_args.kind, "catalog_version": catalog.catalog_version}
        emit_pipe_envelope(command="list", verdict="PASS", summary=summary, items=items, output_format=output_format)
        return 0
    print(render_list_text(items, parsed_args.kind))
    return 0


def _handle_show(catalog: CatalogSpec, parsed_args: argparse.Namespace, output_format: str) -> int:
    requested = list(parsed_args.commands)
    if parsed_args.from_stdin:
        requested.extend(read_stdin_command_names(sys.stdin))
    requested = list(dict.fromkeys(requested))
    if not requested:
        raise ValueError("show requires at least one command name or --from-stdin")
    found = []
    missing = []
    for name in requested:
        entry = find_command_entry(catalog, name)
        if entry is None:
            missing.append(name)
        else:
            found.append(entry)
    if missing:
        message = f"Unknown command(s) in catalog: {', '.join(missing)}"
        if output_format == "json":
            print(render_error_envelope(command="show", code="NOT_FOUND", message=message, target=missing[0], fix="Run `cli-catalog list --kind all` to view registered commands."))
        else:
            print(f"cli-catalog: error: {message}", file=sys.stderr)
        return 1
    if output_format in ("json", "ndjson"):
        items = [entry.to_dict() for entry in found]
        summary = {"count": len(items), "catalog_version": catalog.catalog_version}
        emit_pipe_envelope(command="show", verdict="PASS", summary=summary, items=items, output_format=output_format)
        return 0
    print(render_show_text(found, catalog))
    return 0


def _handle_pipes(catalog: CatalogSpec, parsed_args: argparse.Namespace, output_format: str) -> int:
    pipe_data = compute_pipe_compatibility(catalog, parsed_args.command)
    if parsed_args.command and find_command_entry(catalog, parsed_args.command) is None:
        message = f"Unknown command in catalog: {parsed_args.command}"
        if output_format == "json":
            print(render_error_envelope(command="pipes", code="NOT_FOUND", message=message, target=parsed_args.command, fix="Run `cli-catalog list --kind self` to view pipe-capable commands."))
        else:
            print(f"cli-catalog: error: {message}", file=sys.stderr)
        return 1
    if output_format in ("json", "ndjson"):
        items = list(pipe_data["recipes"])
        summary = {
            "command": pipe_data["command"],
            "upstream_count": len(pipe_data["upstream"]),
            "downstream_count": len(pipe_data["downstream"]),
            "recipe_count": len(items),
            "upstream": pipe_data["upstream"],
            "downstream": pipe_data["downstream"],
        }
        emit_pipe_envelope(command="pipes", verdict="PASS", summary=summary, items=items, output_format=output_format)
        return 0
    print(render_pipes_text(pipe_data))
    return 0


def _handle_schema(parsed_args: argparse.Namespace, output_format: str) -> int:
    if parsed_args.name is None:
        items = [{"id": name, "path": str(DEFAULT_SCHEMAS_DIR / filename)} for name, filename in sorted(SCHEMA_FILE_MAP.items())]
        if output_format in ("json", "ndjson"):
            emit_pipe_envelope(command="schema", verdict="PASS", summary={"count": len(items)}, items=items, output_format=output_format)
            return 0
        for item in items:
            print(f"{item['id']:<10} {item['path']}")
        return 0
    schema_document = load_schema_document(DEFAULT_SCHEMAS_DIR, parsed_args.name)
    if output_format == "ndjson":
        emit_pipe_envelope(
            command="schema",
            verdict="PASS",
            summary={"name": parsed_args.name},
            items=[{"name": parsed_args.name, "schema": schema_document}],
            output_format="ndjson",
        )
        return 0
    if output_format == "json":
        print(render_pipe_envelope(command="schema", verdict="PASS", summary={"name": parsed_args.name}, items=[schema_document], output_format="json"))
        return 0
    print(json.dumps(schema_document, ensure_ascii=False, indent=2))
    return 0


def _handle_verify(catalog_path: Path, parsed_args: argparse.Namespace, output_format: str) -> int:
    effective_bin_dir = parsed_args.bin_dir
    if effective_bin_dir is None and catalog_path.resolve() == DEFAULT_CATALOG_PATH.resolve() and DEFAULT_WORKSPACE_BIN_DIR.is_dir():
        effective_bin_dir = DEFAULT_WORKSPACE_BIN_DIR
    verdict, summary, findings = verify_catalog_integrity(
        catalog_path,
        bin_dir=effective_bin_dir,
        schemas_dir=DEFAULT_SCHEMAS_DIR,
    )
    if output_format in ("json", "ndjson"):
        emit_pipe_envelope(command="verify", verdict=verdict, summary=summary, items=findings, output_format=output_format)
    else:
        print(render_verify_text(verdict, summary, findings))
    if verdict == "FAIL" or (parsed_args.strict and verdict == "WARN"):
        return 1
    return 0


def _dispatch_subcommand(parsed_args: argparse.Namespace, output_format: str) -> int:
    catalog_path = parsed_args.catalog if parsed_args.catalog is not None else DEFAULT_CATALOG_PATH
    if parsed_args.subcommand == "schema":
        return _handle_schema(parsed_args, output_format)
    if parsed_args.subcommand == "verify":
        return _handle_verify(catalog_path, parsed_args, output_format)
    catalog = load_catalog(catalog_path)
    if parsed_args.subcommand == "list":
        return _handle_list(catalog, parsed_args, output_format)
    if parsed_args.subcommand == "show":
        return _handle_show(catalog, parsed_args, output_format)
    if parsed_args.subcommand == "pipes":
        return _handle_pipes(catalog, parsed_args, output_format)
    raise ValueError(f"Unsupported subcommand: {parsed_args.subcommand}")


def _execute_cli(argv: Sequence[str] | None, _cancel_event: threading.Event) -> int:
    parser = build_parser()
    parsed_args = parser.parse_args(argv)
    if parsed_args.show_help:
        print(_UNIFIED_HELP_TEXT.rstrip())
        return 0
    if not parsed_args.subcommand:
        parser.error("Provide a subcommand: list, show, pipes, schema, or verify (try --help)")
    output_format = _resolve_output_format(parsed_args)
    try:
        return _dispatch_subcommand(parsed_args, output_format)
    except ValueError as input_error:
        print(f"cli-catalog: error: {input_error}", file=sys.stderr)
        return 2


def main(argv: Sequence[str] | None = None) -> int:
    """Execute cli-catalog with SIGPIPE, SIGINT (130), and SIGTERM (143) safety."""
    return run_cli_with_cancel_guards(lambda cancel_event: _execute_cli(argv, cancel_event))
