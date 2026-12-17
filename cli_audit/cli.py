# ---
# title: cli-audit-cli
# description: cli-audit 구동 어댑터(Driving Adapter) · Composition Root · 공유 커널 기반 시그널 안전 진입점
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] CLI 진입점의 SIGPIPE/SIGINT/SIGTERM/SystemExit 가드와 argv --color 사전 스캔이 quality_gates와 중복되어 있었고,
#   기본 argparse.ArgumentParser.error()가 미인식 플래그 내 원시 ANSI/OSC 52 이스케이프를 NO_COLOR=1 stderr로
#   무살균 방출했다(CWE-150). cli_runtime.SanitizingArgumentParser와 ColorPreference SSOT로 통합한다.
#   참고 도서: 만들면서 배우는 클린아키텍처(Composition Root · Driving Adapter), 리팩터링 2판(Split Phase · Extract Function),
#   굳코드 배드코드(출력 살균), Code Complete 2(Ch.8.1 입력 경계 검증), 소프트웨어 아키텍처 The Hard Parts(Ch.8 Shared Kernel).
#   참고 표준: POSIX.1-2024 §12.2 & Shell §2.8.2, CWE-150 (https://cwe.mitre.org/data/definitions/150.html),
#   Python signal Docs Note on SIGPIPE, clig.dev, no-color.org, sysexits(3).
# [동작] 입력: CLI 인자(targets, --timeout, --json, --strict, --color, --jobs, --max-output-bytes, --no-pty, --version) →
#   처리: cli_runtime 시그널·취소 가드 및 argv 사전 스캔 색상 결정, 인자 경계 검증(초과 시 exit 2),
#   PathExecutableResolver·SubprocessProber·ContractAuditor·Renderer 조립 및 감사 실행 →
#   출력: 텍스트 또는 JSON 표준출력, 통과 exit 0 · 실패 exit 1 · 인자 오류 exit 2 · SIGINT 130 · SIGTERM 143
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_properties.py, tests/test_concurrency_and_signals.py,
#   tests/test_fault_injection.py, `cli-audit.py --strict`, `arch-fitness.py --strict`, `ruff check`,
#   `source-header lint --strict` 통과.
# [한계] SIGTERM 핸들러 등록은 메인 스레드 실행 시에만 적용되며 워커 스레드 내 직접 호출 시 안전하게 건너뛴다.

"""Driving CLI adapter and composition root for cli-audit."""

from __future__ import annotations

import argparse
import math
import os
import shlex
import sys
import threading
from collections.abc import Sequence
from typing import Any

from cli_audit.models import (
    CLI_AUDIT_VERSION,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_PROBE_TIMEOUT_SECONDS,
    MAX_CONCURRENT_JOBS,
    MAX_PROBE_TIMEOUT_SECONDS,
    AuditConfig,
    ColorPreference,
    Verdict,
)
from cli_audit.pipe_rules import (
    default_catalog_path_str,
    read_pipe_targets,
    resolve_catalog_audit_plan,
)
from cli_audit.probe import SubprocessProber
from cli_audit.render import JsonReportRenderer, TerminalColorPolicy, TextReportRenderer
from cli_audit.resolver import PathExecutableResolver
from cli_audit.rules import ContractAuditor
from cli_runtime import (
    SanitizingArgumentParser,
    argv_requests_help,
    extract_color_preference_from_argv,
    run_cli_with_cancel_guards,
)

_COLOR_CHOICES: tuple[str, ...] = tuple(mode.value for mode in ColorPreference)


def _register_pipe_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default=None,
        dest="output_format",
        help="Output format: text or json (alias for --json, AE-01).",
    )
    parser.add_argument(
        "--pipe-probe",
        default=None,
        help="Optional argument string to probe CLI-06/CLI-07 pipe JSON/NDJSON schema contract.",
    )
    parser.add_argument(
        "--targets-from",
        default=None,
        help="Legacy alias: read target CLI names/paths from stdin ('-').",
    )
    parser.add_argument(
        "--from-stdin",
        action="store_true",
        help="Read target CLI names/paths from stdin via plain lines, AE-01 JSON, or NDJSON.",
    )
    parser.add_argument(
        "--catalog",
        nargs="?",
        const=default_catalog_path_str(),
        default=None,
        help="Audit self-made commands declared in bin-cli-catalog.json with per-tool CLI-06/CLI-07 probes.",
    )
    parser.add_argument(
        "--help-contract",
        action="store_true",
        help="Evaluate CLI-08 unified 6-section --help contract (Usage/Examples/Options/Exit Codes).",
    )
    parser.add_argument(
        "--broken-pipe",
        action="store_true",
        help="Evaluate CLI-09 closed-pipe (EPIPE/SIGPIPE) stderr cleanliness and POSIX 141/-13 exit.",
    )


def _register_cli_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "targets",
        nargs="*",
        help="One or more CLI command names on PATH or explicit executable paths.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_PROBE_TIMEOUT_SECONDS,
        help=(
            f"Per-probe subprocess timeout in seconds "
            f"(default: {DEFAULT_PROBE_TIMEOUT_SECONDS}, max: {MAX_PROBE_TIMEOUT_SECONDS:g})."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit deterministic machine-readable JSON to stdout.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat SHOULD warnings (e.g. missing --version) as audit failures.",
    )
    parser.add_argument(
        "--color",
        choices=_COLOR_CHOICES,
        default=ColorPreference.AUTO.value,
        help="Control ANSI colors for text output: auto, always, or never (default: auto).",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=1,
        help=(
            "Bounded concurrent worker count for multi-target audits "
            f"(1..{MAX_CONCURRENT_JOBS}, default: 1)."
        ),
    )
    parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=DEFAULT_MAX_OUTPUT_BYTES,
        help=f"Per-stream byte capture cap preventing OOM (default: {DEFAULT_MAX_OUTPUT_BYTES}).",
    )
    parser.add_argument(
        "--no-pty",
        action="store_true",
        help="Use pipes instead of a POSIX PTY when probing CLI-03 (NO_COLOR=1).",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {CLI_AUDIT_VERSION}",
    )


def build_parser(color_enabled: bool | None = None) -> argparse.ArgumentParser:
    """Build the cli-audit ArgumentParser with Python 3.9~3.14 color parity and AE-08 help."""
    effective_color = (
        TerminalColorPolicy.should_colorize(ColorPreference.AUTO)
        if color_enabled is None
        else color_enabled
    )
    parser_options: dict[str, Any] = {
        "prog": "cli-audit",
        "description": (
            "cli-audit — Audit CLI executables against POSIX/GNU/NO_COLOR/JSON Schema/help/pipe "
            "black-box contracts (CLI-01 ~ CLI-09).\n\n"
            "Examples:\n"
            "  cli-audit req-lint --strict\n"
            "  cli-audit --catalog --strict\n"
            "  cli-catalog list --kind self --json | cli-audit --from-stdin --strict --json"
        ),
        "epilog": (
            "Exit Codes:\n"
            "  0    All evaluated targets passed\n"
            "  1    One or more contract checks failed (or WARN under --strict)\n"
            "  2    Invalid CLI arguments or catalog/stdin input error\n"
            "  130  Interrupted by SIGINT\n"
            "  141  Downstream pipe closed (SIGPIPE)\n\n"
            "Environment:\n"
            "  NO_COLOR   Disable ANSI escape sequences when non-empty"
        ),
        "formatter_class": argparse.RawDescriptionHelpFormatter,
    }
    if sys.version_info >= (3, 14):
        parser_options["color"] = effective_color
    parser = SanitizingArgumentParser(**parser_options)
    _register_cli_arguments(parser)
    _register_pipe_arguments(parser)
    return parser


def _validate_pipe_arguments(
    parser: argparse.ArgumentParser,
    parsed_args: argparse.Namespace,
) -> None:
    if parsed_args.pipe_probe is not None:
        try:
            probe_tokens = shlex.split(parsed_args.pipe_probe)
        except ValueError as parse_error:
            parser.error(f"Invalid --pipe-probe argument syntax: {parse_error}")
        if not probe_tokens:
            parser.error("--pipe-probe requires at least one argument token")
    if parsed_args.targets_from is not None and parsed_args.targets_from != "-":
        parser.error("--targets-from currently supports only '-' (stdin pipe)")
    has_source = bool(parsed_args.targets) or parsed_args.targets_from is not None or parsed_args.from_stdin or parsed_args.catalog is not None
    if not has_source:
        parser.error("Provide at least one target, --from-stdin, --targets-from -, or --catalog")


def validate_cli_arguments(
    parser: argparse.ArgumentParser,
    parsed_args: argparse.Namespace,
) -> None:
    """Enforce finite numeric bounds before spawning any subprocess."""
    timeout_seconds = parsed_args.timeout
    if (
        not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
        or timeout_seconds > MAX_PROBE_TIMEOUT_SECONDS
    ):
        parser.error(
            f"--timeout must be a finite number in (0, {MAX_PROBE_TIMEOUT_SECONDS:g}]",
        )
    if parsed_args.jobs < 1 or parsed_args.jobs > MAX_CONCURRENT_JOBS:
        parser.error(f"--jobs must be an integer between 1 and {MAX_CONCURRENT_JOBS}")
    if parsed_args.max_output_bytes < 1024:
        parser.error("--max-output-bytes must be at least 1024")
    _validate_pipe_arguments(parser, parsed_args)


def _resolve_audit_targets(
    parser: argparse.ArgumentParser,
    parsed_args: argparse.Namespace,
) -> tuple[list[str], tuple[tuple[str, tuple[str, ...]], ...]]:
    targets = list(parsed_args.targets)
    if parsed_args.from_stdin or parsed_args.targets_from == "-":
        try:
            targets.extend(read_pipe_targets(sys.stdin))
        except ValueError as pipe_error:
            parser.error(str(pipe_error))
    if parsed_args.catalog is not None:
        try:
            return resolve_catalog_audit_plan(parsed_args.catalog, targets)
        except ValueError as catalog_error:
            parser.error(str(catalog_error))
    deduplicated = list(dict.fromkeys(targets))
    if not deduplicated:
        parser.error("No audit targets resolved from arguments or stdin pipe")
    return deduplicated, ()


def _execute_cli(argv: Sequence[str] | None, cancel_event: threading.Event) -> int:
    env_snapshot = dict(os.environ)
    raw_color_preference = extract_color_preference_from_argv(argv, valid_modes=_COLOR_CHOICES)
    parser_color_preference = ColorPreference(raw_color_preference)
    parser_stream = sys.stdout if argv_requests_help(argv) else sys.stderr
    parser_color = TerminalColorPolicy.should_colorize(
        parser_color_preference,
        env=env_snapshot,
        stream=parser_stream,
    )
    parser = build_parser(color_enabled=parser_color)
    parsed_args = parser.parse_args(argv)
    validate_cli_arguments(parser, parsed_args)
    resolved_targets, catalog_pipe_probes = _resolve_audit_targets(parser, parsed_args)

    auditor = ContractAuditor(
        PathExecutableResolver(),
        SubprocessProber(cancel_event=cancel_event),
    )
    pipe_probe_args = tuple(shlex.split(parsed_args.pipe_probe)) if parsed_args.pipe_probe else ()
    config = AuditConfig(
        timeout_seconds=parsed_args.timeout,
        strict=parsed_args.strict,
        jobs=parsed_args.jobs,
        max_output_bytes=parsed_args.max_output_bytes,
        use_pty_for_no_color=not parsed_args.no_pty,
        pipe_probe_args=pipe_probe_args,
        check_help_contract=parsed_args.help_contract,
        check_broken_pipe=parsed_args.broken_pipe or bool(parsed_args.catalog),
        target_pipe_probes=catalog_pipe_probes,
    )
    audit_report = auditor.audit_many(
        resolved_targets,
        config=config,
        base_env=env_snapshot,
        cancel_event=cancel_event,
    )

    emit_json = parsed_args.output_json or parsed_args.output_format == "json"
    if emit_json:
        rendered = JsonReportRenderer().render(audit_report)
    else:
        preference = ColorPreference(parsed_args.color)
        color_enabled = TerminalColorPolicy.should_colorize(preference, env=env_snapshot)
        rendered = TextReportRenderer().render(audit_report, color_enabled=color_enabled)

    print(rendered)
    return 1 if audit_report.verdict == Verdict.FAIL.value else 0


def main(argv: Sequence[str] | None = None) -> int:  # ---- 1
    """Execute the Composition Root entrypoint with SIGPIPE, SIGINT (130), and SIGTERM safety."""
    return run_cli_with_cancel_guards(lambda cancel_event: _execute_cli(argv, cancel_event))


# ======== 노트 ========
# 1 공유 런타임 커널 기반 시그널 수명 주기 단일화
#   설명: cli_runtime.run_cli_with_cancel_guards로 SIGPIPE/SIGINT(130)/SIGTERM(143)/SystemExit 수명 주기를 quality_gates와 단일화한다.
#   관련: cli_runtime.py, POSIX.1-2024 Shell §2.8.2, Python signal Docs Note on SIGPIPE, 만들면서 배우는 클린아키텍처
#   개념: Composition Root · Shared Kernel · 시그널 안전 종료
