#!/usr/bin/env python3
# ---
# title: mut-audit
# description: 순수 Python 3.9+ stdlib AST Mutation Testing CLI 진입점(5단계 Split Phase · 취소 가능 병렬 워커 · 격리 샌드박스)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 외부 PyPI 변이 도구 없이 오프라인·시스템 Python 3.9+ 환경에서 핵심 도메인 모듈의 실제 Mutation Score를
#   측정하고 약한 단언(Weak Assertions)을 자동 적발하기 위한 독립 CLI 진입점이 필요하다.
#   또한 --workers > 1 실행 중 SIGTERM/SIGINT 취소 전파와 .quality-gates.json source_paths·exclude_globs 연동을 보장한다.
#   참고 도서: 리팩터링 2판(Split Phase), 유닛 테스팅 단위 테스트(Vladimir Khorikov), 만들면서 배우는 클린아키텍처,
#   Code Complete 2(Ch.8.1 입력 경계 검증).
#   참고 논문·표준: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf), POSIX.1-2024 §12.2 & Signal Cancellation,
#   clig.dev, no-color.org, Python signal Docs Note on SIGPIPE, docs/cli-standards/02-agent-ergonomic-cli-spec.md (AE-01, AE-07, AE-08).
# [동작] 입력: 변이 대상 Python 파일 경로(생략 시 .quality-gates.json source_paths 사용) 및 실행·격리·점수 옵션 →
#   처리: 공유 취소 이벤트 기반 시그널 가드 및 경계 검증 후 quality_gates.mutation 5단계 파이프라인을 디스크 무수정 실행 →
#   출력: NO_COLOR 준수 텍스트 또는 verdict 포함 schema_version=1 JSON, 통과 exit 0 · 점수 미달 exit 1 · 인자/오류 exit 2 · SIGINT 130 · SIGTERM 143
# [확인] `cli-audit.py --strict mut-audit.py`, `arch-fitness.py --strict`, tests/test_quality_gates_mutation.py,
#   tests/test_concurrency_and_signals.py(--workers 2 SIGTERM 즉시 회수), `ruff check`, `source-header lint --strict` 통과.
# [한계] First-Order AST 변이 6종을 대상으로 하며, 기준 테스트 자체가 비결정적이거나 실패 상태면 즉시 exit 2로 중단한다.

from __future__ import annotations

import argparse
import json
import math
import os
import shlex
import stat
import sys
import threading
import tokenize
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_PACKAGE_ROOT = str(Path(__file__).resolve().parent)
if not sys.path or sys.path[0] != _PACKAGE_ROOT:
    sys.path[:] = [_PACKAGE_ROOT, *(entry for entry in sys.path if entry != _PACKAGE_ROOT)]

from quality_gates.mutation import (  # noqa: E402
    MutationRunConfig,
    collect_git_changed_lines,
    mutation_report_to_dict,
    render_mutation_report_text,
    run_mutation_audit,
)
from quality_gates.shared import (  # noqa: E402
    QUALITY_GATES_VERSION,
    SanitizingArgumentParser,
    argv_requests_help,
    escape_c1_controls_for_json,
    extract_color_preference_from_argv,
    is_quarantined_bak_path,
    load_gate_config,
    resolve_confined_path,
    run_cli_with_cancel_guards,
    sanitize_terminal_text,
    should_colorize_stream,
)

_MAX_TIMEOUT_SECONDS = 3600.0


def _register_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("targets", nargs="*", help="Python source files to mutate (defaults to .quality-gates.json source_paths).")
    parser.add_argument("--repo-root", default=".", help="Repository root containing source files and tests (default: .).")
    parser.add_argument("--test-cmd", default=None, help="Test command arguments passed after the Python executable.")
    parser.add_argument("--python", default="auto", help="Python interpreter path or 'auto' (default: auto).")
    parser.add_argument("--sandbox", choices=("shadow", "metapath"), default="shadow", help="Isolation sandbox mode.")
    parser.add_argument("--workers", type=int, default=1, help="Parallel worker count (1..16, default: 1).")
    parser.add_argument("--min-score", type=float, default=0.0, help="Minimum required Mutation Score percentage (0..100).")
    parser.add_argument("--timeout", type=float, default=None, help="Hard per-probe timeout in seconds (0..3600, default: adaptive).")
    parser.add_argument("--max-mutants", type=int, default=None, help="Optional positive cap for deterministic uniform mutant sampling.")
    parser.add_argument("--diff-only", default=None, help="Restrict mutations to lines modified since this git ref.")
    parser.add_argument("--no-coverage-guided", action="store_true", help="Disable sys.settrace coverage-guided pruning.")
    parser.add_argument("--json", action="store_true", dest="output_json", help="Emit schema_version=1 JSON to stdout.")
    parser.add_argument("--format", choices=("text", "json"), default=None, dest="output_format", help="Output format: text or json (AE-01).")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="ANSI color policy.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {QUALITY_GATES_VERSION}")


def build_parser(color_enabled: bool | None = None) -> argparse.ArgumentParser:
    """Build the mut-audit ArgumentParser honoring explicit --color and AE-08 top-20 help."""
    effective_color = should_colorize_stream("auto") if color_enabled is None else color_enabled
    parser_options: dict[str, Any] = {
        "prog": "mut-audit",
        "description": (
            "Zero-dependency Python 3.9+ AST Mutation Testing gate with TCE and isolated sandboxes.\n\n"
            "Examples:\n"
            "  ./mut-audit.py cli_audit/rules.py --min-score 85\n"
            "  ./mut-audit.py cli_audit/sanitize.py --sandbox metapath --timeout 30 --json"
        ),
        "formatter_class": argparse.RawDescriptionHelpFormatter,
    }
    if sys.version_info >= (3, 14):
        parser_options["color"] = effective_color
    parser = SanitizingArgumentParser(**parser_options)
    _register_arguments(parser)
    return parser


def _resolve_relative_targets(repo_root: Path, raw_targets: Sequence[str]) -> tuple[Path, ...]:
    if not raw_targets:
        raise ValueError("Provide at least one target file or configure source_paths in .quality-gates.json")
    resolved_root = repo_root.resolve()
    resolved_targets: list[Path] = []
    for raw_target in raw_targets:
        if is_quarantined_bak_path(raw_target):
            raise ValueError(f"Quarantined .bak target file is disallowed: {raw_target}")
        confined = resolve_confined_path(resolved_root, raw_target, reject_symlinks=True)
        if is_quarantined_bak_path(confined):
            raise ValueError(f"Quarantined .bak target file is disallowed: {raw_target}")
        try:
            entry_stat = os.lstat(confined)
        except FileNotFoundError as missing_error:
            raise ValueError(f"Mutation target file does not exist: {raw_target}") from missing_error
        if not stat.S_ISREG(entry_stat.st_mode):
            raise ValueError(f"Mutation target must be a regular file: {raw_target}")
        resolved_targets.append(confined.relative_to(resolved_root))
    return tuple(resolved_targets)


def _validate_arguments(parser: argparse.ArgumentParser, parsed_args: argparse.Namespace) -> None:
    if parsed_args.workers < 1 or parsed_args.workers > 16:
        parser.error("--workers must be between 1 and 16")
    if not math.isfinite(parsed_args.min_score) or parsed_args.min_score < 0.0 or parsed_args.min_score > 100.0:
        parser.error("--min-score must be a finite number between 0 and 100")
    if parsed_args.max_mutants is not None and parsed_args.max_mutants < 1:
        parser.error("--max-mutants must be a positive integer")
    if parsed_args.timeout is not None and (
        not math.isfinite(parsed_args.timeout) or parsed_args.timeout <= 0.0 or parsed_args.timeout > _MAX_TIMEOUT_SECONDS
    ):
        parser.error(f"--timeout must be a finite number in (0, {_MAX_TIMEOUT_SECONDS:g}]")


def _resolve_test_command(
    raw_test_command: str | None,
    default_command: tuple[str, ...],
) -> tuple[str, ...]:
    if raw_test_command is None:
        if not default_command:
            raise ValueError("Configured test_command must not be empty")
        return default_command
    tokens = tuple(shlex.split(raw_test_command))
    if not tokens:
        raise ValueError("--test-cmd must not be empty or whitespace-only")
    return tokens


def _execute_cli(argv: Sequence[str] | None, cancel_event: threading.Event) -> int:
    pre_color_preference = extract_color_preference_from_argv(argv)
    parser_stream = sys.stdout if argv_requests_help(argv) else sys.stderr
    parser = build_parser(
        color_enabled=should_colorize_stream(pre_color_preference, stream=parser_stream),
    )
    parsed_args = parser.parse_args(argv)
    _validate_arguments(parser, parsed_args)

    try:
        repo_root = Path(parsed_args.repo_root).resolve()
        gate_config = load_gate_config(repo_root)
        raw_targets = parsed_args.targets if parsed_args.targets else list(gate_config.source_paths)
        target_files = _resolve_relative_targets(repo_root, raw_targets)
        test_command = _resolve_test_command(parsed_args.test_cmd, gate_config.test_command)
        allowed_lines = (
            collect_git_changed_lines(repo_root, parsed_args.diff_only, cancel_event=cancel_event)
            if parsed_args.diff_only
            else None
        )
        run_config = MutationRunConfig(
            repo_root=repo_root,
            target_files=target_files,
            test_command=test_command,
            python_executable=parsed_args.python,
            coverage_guided=not parsed_args.no_coverage_guided,
            sandbox_mode=parsed_args.sandbox,
            max_workers=parsed_args.workers,
            max_mutants=parsed_args.max_mutants,
            allowed_lines_by_file=allowed_lines,
            min_score_percent=parsed_args.min_score,
            timeout_seconds=parsed_args.timeout,
            exclude_globs=gate_config.exclude_globs,
        )
        report = run_mutation_audit(run_config, cancel_event=cancel_event)
    except (
        OSError,
        UnicodeDecodeError,
        SyntaxError,
        tokenize.TokenError,
        json.JSONDecodeError,
        ValueError,
        TypeError,
        RuntimeError,
    ) as cli_error:
        print(f"error: {sanitize_terminal_text(str(cli_error))}", file=sys.stderr)
        return 2

    if parsed_args.output_json or parsed_args.output_format == "json":
        rendered_json = json.dumps(mutation_report_to_dict(report), ensure_ascii=False, indent=2)
        print(escape_c1_controls_for_json(rendered_json))
    else:
        color_enabled = should_colorize_stream(parsed_args.color)
        print(render_mutation_report_text(report, color_enabled=color_enabled))
    effective_total = report.killed_count + report.timeout_count + report.survived_count + report.uncovered_count
    if report.error_count > 0 and effective_total == 0:
        return 2
    return 1 if report.verdict == "FAIL" else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Signal-safe entrypoint propagating cancellation to worker pools on SIGINT/SIGTERM."""
    return run_cli_with_cancel_guards(lambda cancel_event: _execute_cli(argv, cancel_event))


if __name__ == "__main__":
    sys.exit(main())
