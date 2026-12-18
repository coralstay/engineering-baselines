# ---
# title: cli-matrix-cli
# description: 매 턴 명령어 실행 매트릭스·스냅샷 기록기 CLI 구동 어댑터 (CLI-01~CLI-09 완전 준수)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-18'
# updated_date: '2026-12-18'
# ---
# [왜] AI로 개발하기 실험 2에서 매 턴 호출된 CLI 도구를 단일 정본 카탈로그 기준으로 기록·집계·루브릭 채점하는
#   표준 명령줄 인터페이스(capture · report · rubric · schema)를 CLI-01~CLI-09 규약에 맞춰 제공한다.
# [동작] 입력: CLI 인자 및 트랜스크립트/스냅샷 파일 또는 stdin 파이프 → 처리: 턴별 스냅샷 캡처·매트릭스 집계·
#   루브릭 채점 → 출력: stdout(text|json|ndjson|markdown), stderr(오류 진단), 종료 코드 0/1/2/130/141.
# [확인] tests/test_cli_matrix.py, cli-audit ./cli-matrix.py --strict --help-contract --broken-pipe 통과.
# [한계] 표준 입력은 CLI-09 규약에 따라 2 MiB 상한을 적용하며, 대용량 트랜스크립트는 --source 경로로 읽는다.

"""Driving CLI adapter for cli-matrix implementing CLI-01 through CLI-09."""

from __future__ import annotations

import argparse
import json
import sys
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cli_matrix import (
    CLI_MATRIX_VERSION,
    DEFAULT_CATALOG_PATH,
    DEFAULT_SNAPSHOT_SCHEMA_PATH,
)
from cli_matrix.collector import build_single_command_turn, collect_turns_from_transcript
from cli_matrix.parser import load_catalog_index
from cli_matrix.render import (
    build_envelope,
    emit_json,
    emit_ndjson,
    render_matrix_markdown,
    render_matrix_text,
    render_rubric_text,
)
from cli_matrix.snapshot import (
    MAX_SNAPSHOT_INPUT_BYTES,
    VALID_AGENTS,
    VALID_ARMS,
    build_execution_matrix,
    build_turn_snapshot,
    evaluate_rubric_from_snapshots,
    load_snapshots_from_text,
    write_snapshots_ndjson,
)
from cli_runtime import SanitizingArgumentParser, run_cli_with_cancel_guards

_UNIFIED_HELP_TEXT = """cli-matrix — 매 턴 명령어 실행 매트릭스 · 스냅샷(NDJSON) 기록 · 실험 루브릭 채점기

Usage:
  cli-matrix <command> [options] [arguments...]

Examples:
  cli-matrix capture --source transcript.jsonl --experiment EXP-2 --arm cli-only --task TASK-01 --out run.ndjson --json
  cli-matrix capture --record-cmd "cli-catalog list --kind self --json | jq '.summary'" --json
  cli-matrix report run.ndjson --format markdown
  cat run.ndjson | cli-matrix rubric --from-stdin --json

Commands:
  capture       Antigravity·Claude 트랜스크립트 또는 단일 명령에서 매 턴 스냅샷(NDJSON) 생성·저장
  report        저장된 턴 스냅샷(NDJSON)에서 Turn x Tool 명령어 실행 매트릭스 집계
  rubric        저장된 턴 스냅샷 기반 실험 1·2 루브릭 자동 계측 축(축 2·축 5) 채점
  schema        공식 cli-turn-snapshot.v1.schema.json (JSON Schema 2020-12) 출력

Options:
  -h, --help                            표준 6절 도움말을 출력하고 종료
  -V, --version                         도구 이름과 버전(SemVer)을 한 줄로 출력
  --format text|json|ndjson|markdown    출력 형식 지정 (기본값: text)
  --json                                RFC 8259 표준 6키 JSON 봉투 출력 (--format json 단축)
  --from-stdin                          표준 입력(최대 2 MiB)에서 NDJSON 스냅샷 수신
  --catalog PATH                        사용자 지정 bin-cli-catalog.json 경로
  --dry-run                             capture 시 디스크에 쓰지 않고 스냅샷 결과만 미리보기

Exit Codes:
  0    정상 완료
  1    검증 실패 또는 카탈로그 위반(--strict 시)
  2    알 수 없는 옵션 · 인자 문법 오류 · 스키마/입력 초과 오류
  130  사용자 인터럽트(SIGINT)
  141  하류 파이프 조기 종료(SIGPIPE)

Environment:
  NO_COLOR   비어 있지 않은 값 설정 시 ANSI/OSC 제어 시퀀스 출력 금지
"""


def _add_common_options(parser: argparse.ArgumentParser, *, suppress: bool = False) -> None:
    fmt_default = argparse.SUPPRESS if suppress else "text"
    bool_default = argparse.SUPPRESS if suppress else False
    path_default = argparse.SUPPRESS if suppress else None
    parser.add_argument(
        "--format",
        choices=("text", "json", "ndjson", "markdown"),
        default=fmt_default,
        dest="output_format",
        help="출력 형식 (text | json | ndjson | markdown)",
    )
    parser.add_argument("--json", action="store_true", default=bool_default, dest="json_flag")
    parser.add_argument("--catalog", type=Path, default=path_default)


def build_parser() -> argparse.ArgumentParser:
    """Construct cli-matrix argument parser adhering to CLI-01~CLI-09."""
    parser = SanitizingArgumentParser(
        prog="cli-matrix",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-h", "--help", action="store_true", dest="show_help")
    parser.add_argument("-V", "--version", action="version", version=f"cli-matrix {CLI_MATRIX_VERSION}")
    _add_common_options(parser, suppress=False)
    sub = parser.add_subparsers(dest="subcommand")

    cap = sub.add_parser("capture", help="매 턴 스냅샷 추출 및 저장")
    cap.add_argument("--source", type=Path, default=None, help="Antigravity 또는 Claude JSONL 경로")
    cap.add_argument("--record-cmd", default=None, help="단일 셸 명령 문자열 직접 스냅샷 기록")
    cap.add_argument("--turn-index", type=int, default=1, help="--record-cmd 사용 시 턴 번호")
    cap.add_argument("--exit-code", type=int, default=None, help="--record-cmd 사용 시 종료 코드")
    cap.add_argument("--experiment", default="EXP-2", help="실험 식별자 (예: EXP-1, EXP-2)")
    cap.add_argument("--arm", choices=VALID_ARMS, default="pilot", help="실험군 구분")
    cap.add_argument("--task", default="TASK-00", help="태스크 식별자")
    cap.add_argument("--agent", choices=VALID_AGENTS, default=None, help="에이전트 이름(생략 시 자동 감지)")
    cap.add_argument("--session-id", default=None, help="세션 식별자")
    cap.add_argument("--out", type=Path, default=None, help="스냅샷 NDJSON 출력 경로")
    cap.add_argument("--append", action="store_true", help="기존 NDJSON 파일 끝에 추가 기록")
    cap.add_argument("--dry-run", action="store_true", help="디스크에 쓰지 않고 결과만 출력")
    _add_common_options(cap, suppress=True)

    rep = sub.add_parser("report", help="Turn x Tool 실행 매트릭스 집계")
    rep.add_argument("files", nargs="*", type=Path, help="스냅샷 NDJSON 파일 경로")
    rep.add_argument("--from-stdin", action="store_true", help="표준 입력에서 NDJSON 스냅샷 수신")
    rep.add_argument("--top", type=int, default=12, help="매트릭스 상위 도구 열 수")
    rep.add_argument("--include-empty", action="store_true", help="명령 호출이 0건인 턴도 포함")
    _add_common_options(rep, suppress=True)

    rub = sub.add_parser("rubric", help="실험 1·2 루브릭 자동 채점 요약")
    rub.add_argument("files", nargs="*", type=Path, help="스냅샷 NDJSON 파일 경로")
    rub.add_argument("--from-stdin", action="store_true", help="표준 입력에서 NDJSON 스냅샷 수신")
    rub.add_argument("--strict", action="store_true", help="미등록 도구 호출 1건 이상이면 종료 코드 1")
    _add_common_options(rub, suppress=True)

    sch = sub.add_parser("schema", help="cli-turn-snapshot.v1.schema.json 출력")
    _add_common_options(sch, suppress=True)
    return parser


def _resolve_format(args: argparse.Namespace) -> str:
    fmt = str(getattr(args, "output_format", "text"))
    json_flag = bool(getattr(args, "json_flag", False))
    if json_flag and fmt not in ("text", "json"):
        raise ValueError(f"Conflicting format options: --json cannot combine with --format {fmt}")
    return "json" if json_flag else fmt


def _read_bounded_stdin() -> str:
    raw = sys.stdin.buffer.read(MAX_SNAPSHOT_INPUT_BYTES + 1)
    if len(raw) > MAX_SNAPSHOT_INPUT_BYTES:
        raise ValueError(f"Stdin exceeds CLI-09 limit of {MAX_SNAPSHOT_INPUT_BYTES} bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 on stdin: {exc}") from exc


def _load_input_snapshots(files: list[Path], from_stdin: bool) -> list[dict[str, Any]]:
    snapshots: list[dict[str, Any]] = []
    if from_stdin:
        snapshots.extend(load_snapshots_from_text(_read_bounded_stdin()))
    for path in files:
        if not path.is_file():
            raise ValueError(f"Snapshot file not found: {path}")
        if path.stat().st_size > MAX_SNAPSHOT_INPUT_BYTES:
            raise ValueError(f"Snapshot file exceeds {MAX_SNAPSHOT_INPUT_BYTES} bytes: {path}")
        snapshots.extend(load_snapshots_from_text(path.read_text(encoding="utf-8")))
    if not from_stdin and not files:
        raise ValueError("Provide at least one snapshot NDJSON file or --from-stdin")
    return snapshots


def _emit_capture_output(
    args: argparse.Namespace,
    output_format: str,
    agent: str,
    snapshots: list[dict[str, Any]],
) -> int:
    if output_format == "ndjson":
        emit_ndjson(snapshots)
        return 0
    matrix = build_execution_matrix(snapshots)
    if output_format == "markdown":
        sys.stdout.write(render_matrix_markdown(matrix))
        return 0
    if output_format == "json":
        summary = {
            "experiment_id": args.experiment,
            "arm": args.arm,
            "task_id": args.task,
            "agent": agent,
            "turns_total": matrix["turns_total"],
            "turns_with_commands": matrix["turns_with_commands"],
            "total_calls": matrix["total_calls"],
            "total_stages": matrix["total_stages"],
            "catalog_adherence_ratio": matrix["catalog_adherence_ratio"],
            "dry_run": bool(args.dry_run),
            "written": bool(args.out and not args.dry_run),
        }
        emit_json(build_envelope("capture", "PASS", summary, snapshots))
        return 0
    sys.stdout.write(render_matrix_text(matrix))
    return 0


def _handle_capture(args: argparse.Namespace, output_format: str) -> int:
    if bool(args.source) == bool(args.record_cmd):
        raise ValueError("Specify exactly one of --source PATH or --record-cmd CMD")
    catalog_index = load_catalog_index(args.catalog or DEFAULT_CATALOG_PATH)
    if args.source:
        detected_agent, raw_turns = collect_turns_from_transcript(args.source)
        session_id = args.session_id or args.source.parent.parent.name or args.source.stem
    else:
        detected_agent = "unknown"
        raw_turns = build_single_command_turn(args.record_cmd, args.turn_index, args.exit_code)
        session_id = args.session_id or "single-turn"
    agent = args.agent or detected_agent
    snapshots = [
        build_turn_snapshot(
            turn,
            catalog_index,
            experiment_id=args.experiment,
            arm=args.arm,
            task_id=args.task,
            agent=agent,
            session_id=session_id,
        )
        for turn in raw_turns
    ]
    if args.out and not args.dry_run:
        write_snapshots_ndjson(args.out, snapshots, append=bool(args.append))
    return _emit_capture_output(args, output_format, agent, snapshots)


def _handle_report(args: argparse.Namespace, output_format: str) -> int:
    snapshots = _load_input_snapshots(list(args.files), bool(args.from_stdin))
    matrix = build_execution_matrix(snapshots, top_tools=max(1, int(args.top)))
    active_only = not bool(args.include_empty)
    if output_format == "ndjson":
        rows = [r for r in matrix["rows"] if (not active_only or r["calls"] > 0)]
        emit_ndjson(rows)
        return 0
    if output_format == "markdown":
        sys.stdout.write(render_matrix_markdown(matrix, active_only=active_only))
        return 0
    if output_format == "json":
        summary = {k: v for k, v in matrix.items() if k != "rows"}
        emit_json(build_envelope("report", "PASS", summary, matrix["rows"]))
        return 0
    sys.stdout.write(render_matrix_text(matrix, active_only=active_only))
    return 0


def _handle_rubric(args: argparse.Namespace, output_format: str) -> int:
    snapshots = _load_input_snapshots(list(args.files), bool(args.from_stdin))
    rubric = evaluate_rubric_from_snapshots(snapshots)
    unreg = rubric["axes"]["axis_2_catalog_adherence"]["unregistered_stages"]
    verdict = "FAIL" if (args.strict and unreg > 0) else "PASS"
    if output_format == "json":
        items = [{"axis": name, **data} for name, data in rubric["axes"].items()]
        summary = {k: v for k, v in rubric.items() if k != "axes"}
        emit_json(build_envelope("rubric", verdict, summary, items))
    elif output_format == "ndjson":
        emit_ndjson([{"axis": name, **data} for name, data in rubric["axes"].items()])
    else:
        sys.stdout.write(render_rubric_text(rubric))
    return 1 if verdict == "FAIL" else 0


def _handle_schema(output_format: str) -> int:
    schema_doc: dict[str, Any] = json.loads(DEFAULT_SNAPSHOT_SCHEMA_PATH.read_text(encoding="utf-8"))
    if output_format == "json":
        summary = {"schema_id": schema_doc.get("$id", ""), "title": schema_doc.get("title", "")}
        emit_json(build_envelope("schema", "PASS", summary, [schema_doc]))
    else:
        emit_json(schema_doc)
    return 0


def _dispatch(argv: Sequence[str] | None, _cancel: threading.Event) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.show_help or args.subcommand is None:
        sys.stdout.write(_UNIFIED_HELP_TEXT)
        return 0
    output_format = _resolve_format(args)
    if args.subcommand == "capture":
        return _handle_capture(args, output_format)
    if args.subcommand == "report":
        return _handle_report(args, output_format)
    if args.subcommand == "rubric":
        return _handle_rubric(args, output_format)
    if args.subcommand == "schema":
        return _handle_schema(output_format)
    raise ValueError(f"Unsupported command: {args.subcommand}")


def main(argv: Sequence[str] | None = None) -> int:
    """Execute cli-matrix with POSIX signal, SIGPIPE(141), and clean error guards."""

    def _run(cancel_event: threading.Event) -> int:
        try:
            return _dispatch(argv, cancel_event)
        except ValueError as exc:
            sys.stderr.write(f"cli-matrix: error: {exc}\n")
            return 2

    return run_cli_with_cancel_guards(_run)
