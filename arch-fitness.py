#!/usr/bin/env python3
# ---
# title: arch-fitness
# description: Neal Ford Architectural Fitness Functions(FF-01~FF-08 · 순환 import · 복잡도 · 명명 · Py3.9 · 파이프 격리 · 멀티셋 래칫) CLI 진입점
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] 함수 비대화(>65L), 파라미터 증식(>7), 깊은 중첩(>3), 순환 import, 축약 변수명, 모듈 결합도(Ce>12),
#   Python 3.9 호환성 위반을 CI와 로컬 개발 루프에서 자동 검증하는 무의존성 피트니스 게이트 CLI가 필요하다.
#   또한 .quality-gates.json의 source_paths·exclude_globs·baseline_path 설정을 실제 진입점에 연동한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외), 소프트웨어 아키텍처 The Hard Parts,
#   Code Complete 2(Steve McConnell Ch.7/8/11), 클린 소프트웨어(ADP · SDP), 레거시코드활용전략(래칫).
#   참고 표준: POSIX.1-2024 §12.2, clig.dev, no-color.org, Python signal Docs Note on SIGPIPE,
#   dev-toolchain decision-26, docs/cli-standards/02-agent-ergonomic-cli-spec.md (AE-08).
# [동작] 입력: 검사할 Python 파일·디렉터리 경로(생략 시 .quality-gates.json source_paths 사용) 및 임계값·래칫·출력 옵션 →
#   처리: argv 사전 스캔 색상 제어·GateConfig 로딩·입력 경로/한도/버전 경계 검증 후
#   quality_gates.fitness AST 엔진으로 FF-01~FF-07 평가 및 멀티셋 래칫 비교/원자적 갱신 →
#   출력: NO_COLOR 준수 텍스트 또는 schema_version=1 JSON, 통과 exit 0 · 위반 exit 1 · 인자/입출력 오류 exit 2
# [확인] `cli-audit.py --strict arch-fitness.py`, `arch-fitness.py --strict` 전수 자기 검증(tests 포함) 0건,
#   tests/test_quality_gates_fitness.py, `ruff check`, `source-header lint --strict` 통과.
# [한계] 정적 AST 분석 범위 밖의 동적 임포트(importlib.import_module)와 런타임 메타프로그래밍은 추적하지 않는다.

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_PACKAGE_ROOT = str(Path(__file__).resolve().parent)
if not sys.path or sys.path[0] != _PACKAGE_ROOT:
    sys.path[:] = [_PACKAGE_ROOT, *(entry for entry in sys.path if entry != _PACKAGE_ROOT)]

from quality_gates.fitness import (  # noqa: E402
    FitnessThresholds,
    evaluate_architecture_fitness,
    fitness_report_to_dict,
    parse_target_python_version,
    render_fitness_report_text,
    save_ratchet_baseline,
)
from quality_gates.shared import (  # noqa: E402
    QUALITY_GATES_VERSION,
    GateConfig,
    SanitizingArgumentParser,
    argv_requests_help,
    escape_c1_controls_for_json,
    extract_color_preference_from_argv,
    is_quarantined_bak_path,
    load_gate_config,
    resolve_confined_path,
    run_cli_with_signal_guards,
    sanitize_terminal_text,
    should_colorize_stream,
)


def _register_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="*", help="Python files or directories to audit (defaults to .quality-gates.json source_paths).")
    parser.add_argument("--repo-root", default=".", help="Repository root for module path resolution (default: .).")
    parser.add_argument("--target-python", default="3.9", help="Target Python version for FF-07 compatibility checks (default: 3.9).")
    parser.add_argument("--max-lines", type=int, default=65, help="Maximum lines per function for FF-01 (default: 65).")
    parser.add_argument("--max-params", type=int, default=7, help="Maximum parameters per function for FF-02 (default: 7).")
    parser.add_argument("--max-nesting", type=int, default=3, help="Maximum real nesting depth for FF-03 (default: 3).")
    parser.add_argument("--max-cc", type=int, default=12, help="Maximum McCabe cyclomatic complexity for FF-03 (default: 12).")
    parser.add_argument("--max-fan-out", type=int, default=12, help="Maximum internal efferent coupling Ce for FF-06 (default: 12).")
    parser.add_argument("--max-imports", type=int, default=15, help="Maximum unique runtime imports per module for FF-06 (default: 15).")
    parser.add_argument("--no-naming", action="store_true", help="Disable FF-05 abbreviated identifier checks.")
    parser.add_argument(
        "--no-pipe-isolation",
        action="store_true",
        help="Disable FF-08 CLI-to-CLI pipe-only isolation checks (for explicit network/daemon repos).",
    )
    parser.add_argument("--baseline", default=None, help="Optional ratchet baseline JSON file path.")
    parser.add_argument("--update-baseline", action="store_true", help="Write current violations atomically to --baseline.")
    parser.add_argument("--strict", action="store_true", help="Treat SHOULD warnings as FAIL.")
    parser.add_argument("--json", action="store_true", dest="output_json", help="Emit schema_version=1 JSON to stdout.")
    parser.add_argument("--format", choices=("text", "json"), default=None, dest="output_format", help="Output format: text or json (AE-01).")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="ANSI color policy.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {QUALITY_GATES_VERSION}")


def build_parser(color_enabled: bool | None = None) -> argparse.ArgumentParser:
    """Build the arch-fitness ArgumentParser honoring explicit --color and AE-08 top-20 help."""
    effective_color = should_colorize_stream("auto") if color_enabled is None else color_enabled
    parser_options: dict[str, Any] = {
        "prog": "arch-fitness",
        "description": (
            "Neal Ford Architectural Fitness Functions gate (FF-01 ~ FF-08) with ratchet baseline support.\n\n"
            "Examples:\n"
            "  ./arch-fitness.py cli-audit.py cli_audit quality_gates tests --strict\n"
            "  ./arch-fitness.py cli_audit --json --baseline .quality-gates-baseline.json"
        ),
        "formatter_class": argparse.RawDescriptionHelpFormatter,
    }
    if sys.version_info >= (3, 14):
        parser_options["color"] = effective_color
    parser = SanitizingArgumentParser(**parser_options)
    _register_arguments(parser)
    return parser


def _build_thresholds(parsed_args: argparse.Namespace) -> FitnessThresholds:
    return FitnessThresholds(
        max_function_lines=parsed_args.max_lines,
        max_parameters=parsed_args.max_params,
        max_nesting_depth=parsed_args.max_nesting,
        max_cyclomatic_complexity=parsed_args.max_cc,
        max_internal_fan_out=parsed_args.max_fan_out,
        max_total_imports=parsed_args.max_imports,
        target_python=parsed_args.target_python,
        check_naming=not parsed_args.no_naming,
        check_pipe_isolation=not parsed_args.no_pipe_isolation,
    )


def _validate_arguments(parser: argparse.ArgumentParser, parsed_args: argparse.Namespace) -> None:
    if min(parsed_args.max_lines, parsed_args.max_params, parsed_args.max_nesting, parsed_args.max_cc) < 1:
        parser.error("--max-lines, --max-params, --max-nesting, and --max-cc must be positive integers")
    if parsed_args.max_fan_out < 0 or parsed_args.max_imports < 0:
        parser.error("--max-fan-out and --max-imports must be non-negative integers")
    try:
        parse_target_python_version(parsed_args.target_python)
    except ValueError as version_error:
        parser.error(str(version_error))


def _resolve_baseline_path(repo_root: Path, cli_baseline: str | None, gate_config: GateConfig) -> Path | None:
    raw_baseline = cli_baseline if cli_baseline is not None else gate_config.baseline_path
    if not raw_baseline:
        return None
    confined = resolve_confined_path(repo_root, raw_baseline, reject_symlinks=True)
    if is_quarantined_bak_path(raw_baseline) or is_quarantined_bak_path(confined):
        raise ValueError(f"Quarantined .bak baseline path is disallowed: {raw_baseline}")
    return confined


def _validate_existing_paths(repo_root: Path, raw_paths: Sequence[str]) -> list[Path]:
    if not raw_paths:
        raise ValueError("Provide at least one input path or configure source_paths in .quality-gates.json")
    validated: list[Path] = []
    for raw_path in raw_paths:
        if is_quarantined_bak_path(raw_path):
            raise ValueError(f"Quarantined .bak input path is disallowed: {raw_path}")
        confined = resolve_confined_path(repo_root, raw_path, reject_symlinks=True)
        if is_quarantined_bak_path(confined):
            raise ValueError(f"Quarantined .bak input path is disallowed: {raw_path}")
        try:
            entry_stat = os.lstat(confined)
        except FileNotFoundError as missing_error:
            raise ValueError(f"Input path does not exist: {raw_path}") from missing_error
        if not (stat.S_ISREG(entry_stat.st_mode) or stat.S_ISDIR(entry_stat.st_mode)):
            raise ValueError(f"Input path is not a regular file or directory: {raw_path}")
        validated.append(Path(raw_path))
    return validated


def _execute_cli(argv: Sequence[str] | None) -> int:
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
        raw_paths = parsed_args.paths if parsed_args.paths else list(gate_config.source_paths)
        target_paths = _validate_existing_paths(repo_root, raw_paths)
        baseline_path = _resolve_baseline_path(repo_root, parsed_args.baseline, gate_config)
        if parsed_args.update_baseline and baseline_path is None:
            raise ValueError("--update-baseline requires --baseline <path> or baseline_path in .quality-gates.json")
        report = evaluate_architecture_fitness(
            repo_root=repo_root,
            target_paths=target_paths,
            thresholds=_build_thresholds(parsed_args),
            strict=parsed_args.strict,
            baseline_path=None if parsed_args.update_baseline else baseline_path,
            exclude_globs=gate_config.exclude_globs,
        )
        if parsed_args.update_baseline and baseline_path is not None:
            save_ratchet_baseline(baseline_path, report.violations, repo_root=repo_root)
    except (OSError, UnicodeDecodeError, SyntaxError, json.JSONDecodeError, ValueError, TypeError, RuntimeError) as cli_error:
        print(f"error: {sanitize_terminal_text(str(cli_error))}", file=sys.stderr)
        return 2

    if parsed_args.output_json or parsed_args.output_format == "json":
        rendered_json = json.dumps(fitness_report_to_dict(report), ensure_ascii=False, indent=2)
        print(escape_c1_controls_for_json(rendered_json))
    else:
        print(render_fitness_report_text(report, color_enabled=should_colorize_stream(parsed_args.color)))
    return 1 if report.verdict == "FAIL" else 0


def main(argv: Sequence[str] | None = None) -> int:
    """Signal-safe entrypoint for arch-fitness."""
    return run_cli_with_signal_guards(lambda: _execute_cli(argv))


if __name__ == "__main__":
    sys.exit(main())
