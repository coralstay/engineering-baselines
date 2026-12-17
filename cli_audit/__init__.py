# ---
# title: cli-audit-package
# description: cli_audit 패키지 공개 API(값 객체 · 3포트 · 어댑터 · 규칙 평가기 · 렌더러 · CLI) 재노출 모듈
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 7개 응집 모듈(models, sanitize, resolver, probe, rules, render, cli)로 분해된 cli_audit 패키지의 공개 심볼과
#   3개 PEP 544 포트(ExecutableResolver, CancellationToken, ProcessProber)를 단일 파사드로 제공한다.
#   참고 도서: GoF 디자인 패턴(Facade), 리팩터링 2판(Move Function), 소프트웨어 아키텍처 The Hard Parts(Ch.7 컴포넌트 경계),
#   만들면서 배우는 클린아키텍처(Ports & Adapters).
#   참고 표준: PEP 544 (https://peps.python.org/pep-0544/), ISO/IEC 25010:2023 Maintainability — Modularity.
# [동작] 입력: 패키지 임포트 요청 → 처리: 내부 7개 모듈의 공개 타입·포트·함수·어댑터 재노출 → 출력: __all__ 공개 네임스페이스
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_properties.py, tests/test_cli_audit_core.py, `arch-fitness.py --strict` 통과.
# [한계] 패키지 초기화 파일 자체는 로직을 포함하지 않으며 모든 구현은 하위 7개 모듈에 위치한다.

"""Public API re-export package for black-box CLI contract auditing."""

from __future__ import annotations

from cli_audit.cli import build_parser, main, validate_cli_arguments
from cli_audit.models import (
    CLI_AUDIT_VERSION,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_PROBE_TIMEOUT_SECONDS,
    MAX_CONCURRENT_JOBS,
    MAX_PROBE_TIMEOUT_SECONDS,
    PROBE_UNKNOWN_FLAG,
    SCHEMA_VERSION,
    AuditConfig,
    AuditReport,
    AuditSummary,
    CancellationToken,
    CheckResult,
    CheckStatus,
    ColorPreference,
    ExecutableResolver,
    FrozenEnv,
    ProbeOutcome,
    ProbeRequest,
    ProcessProber,
    ResolvedExecutable,
    RuleLevel,
    TargetReport,
    Verdict,
)
from cli_audit.probe import (
    SubprocessProber,
    build_probe_env,
    format_timeout_seconds,
    terminate_process_tree,
)
from cli_audit.render import (
    JsonReportRenderer,
    TerminalColorPolicy,
    TextReportRenderer,
    colorize,
    should_use_color,
)
from cli_audit.resolver import PathExecutableResolver
from cli_audit.rules import (
    ContractAuditor,
    build_audit_report,
    build_probe_request,
    compute_verdict,
    evaluate_help,
    evaluate_help_outcome,
    evaluate_invalid_flag,
    evaluate_invalid_flag_outcome,
    evaluate_no_color,
    evaluate_no_color_outcome,
    evaluate_version,
    evaluate_version_outcome,
)
from cli_audit.sanitize import (
    CONTROL_CHAR_RUN_PATTERN,
    CSI_ESCAPE_PATTERN,
    DCS_ESCAPE_PATTERN,
    OSC_ESCAPE_PATTERN,
    TERMINAL_ESCAPE_PATTERN,
    TRACEBACK_MARKER,
    IncrementalEscapeScanner,
    extract_preview_line,
    find_terminal_escapes,
    has_unhandled_crash_signature,
    sanitize_surrogates,
    sanitize_terminal_text,
    strip_terminal_escapes,
)

__all__ = [
    "CLI_AUDIT_VERSION",
    "CONTROL_CHAR_RUN_PATTERN",
    "CSI_ESCAPE_PATTERN",
    "DCS_ESCAPE_PATTERN",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_PROBE_TIMEOUT_SECONDS",
    "MAX_CONCURRENT_JOBS",
    "MAX_PROBE_TIMEOUT_SECONDS",
    "OSC_ESCAPE_PATTERN",
    "PROBE_UNKNOWN_FLAG",
    "SCHEMA_VERSION",
    "TERMINAL_ESCAPE_PATTERN",
    "TRACEBACK_MARKER",
    "AuditConfig",
    "AuditReport",
    "AuditSummary",
    "CancellationToken",
    "CheckResult",
    "CheckStatus",
    "ColorPreference",
    "ContractAuditor",
    "ExecutableResolver",
    "FrozenEnv",
    "IncrementalEscapeScanner",
    "JsonReportRenderer",
    "PathExecutableResolver",
    "ProbeOutcome",
    "ProbeRequest",
    "ProcessProber",
    "ResolvedExecutable",
    "RuleLevel",
    "SubprocessProber",
    "TargetReport",
    "TerminalColorPolicy",
    "TextReportRenderer",
    "Verdict",
    "build_audit_report",
    "build_parser",
    "build_probe_env",
    "build_probe_request",
    "colorize",
    "compute_verdict",
    "evaluate_help",
    "evaluate_help_outcome",
    "evaluate_invalid_flag",
    "evaluate_invalid_flag_outcome",
    "evaluate_no_color",
    "evaluate_no_color_outcome",
    "evaluate_version",
    "evaluate_version_outcome",
    "extract_preview_line",
    "find_terminal_escapes",
    "format_timeout_seconds",
    "has_unhandled_crash_signature",
    "main",
    "sanitize_surrogates",
    "sanitize_terminal_text",
    "should_use_color",
    "strip_terminal_escapes",
    "terminate_process_tree",
    "validate_cli_arguments",
]
