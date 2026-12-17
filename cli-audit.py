#!/usr/bin/env python3
# ---
# title: cli-audit
# description: POSIX·GNU·NO_COLOR·sysexits·Agent-Ergonomic CLI 계약을 블랙박스로 검증하는 결정론적 감사 도구 파사드
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 파사드 함수(check_no_color · check_invalid_flag · resolve_executable)가 ContractAuditor와
#   서로 다른 프로브 정책·PTY 기본값·심볼릭 링크 경로를 사용해 3건의 PASS/FAIL 판정 역전이 발생했고,
#   `if _PACKAGE_ROOT not in sys.path` 검사가 오염된 PYTHONPATH 앞선 항목의 모듈 섀도잉(CWE-427)을 허용했다.
#   공유 프로브 팩토리, 완전 동기화 __all__, 인덱스-0 우선 sys.path 부트스트랩으로 정비한다.
#   참고 도서: GoF 디자인 패턴(Facade), 리팩터링 2판(Split Phase · Extract Function), 켄트 벡의 Tidy First,
#   실용주의 프로그래머(방어적 진입점), 소프트웨어 아키텍처 The Hard Parts(Ch.7 컴포넌트 경계).
#   참고 표준: MITRE CWE-427 (https://cwe.mitre.org/data/definitions/427.html), NIST SP 800-218 SSDF v1.1 (PS.1/PW.1),
#   POSIX.1-2024 §12.2, GNU CLI Standards, clig.dev, no-color.org, force-color.org, sysexits(3),
#   RFC 8259, ISO/IEC/IEEE 42010:2022 Architecture Description — Interface Correspondence.
# [동작] 입력: CLI 명령명 또는 실행 파일 경로 1개 이상(`--timeout`, `--json`, `--strict`, `--color`, `--jobs`,
#   `--max-output-bytes`, `--no-pty`, `--version`) →
#   처리: 저장소 루트를 sys.path에 보정한 뒤 cli_audit 패키지와 동일 프로브 정책으로 위임·재노출 →
#   출력: 제어문자·ANSI가 살균된 사람용 요약표 또는 RFC 8259 JSON, 통과 exit 0 · 위반 exit 1 · 인자 오류 exit 2 · SIGINT 130 · SIGTERM 143
# [확인] python3/Py3.9 unittest, pytest+Hypothesis, tests/test_cli_audit_core.py(파사드↔ContractAuditor 동치성),
#   `cli-audit.py --strict` 자기 감사 2회 멱등 실행, `ruff check`, `source-header lint --strict`, `arch-fitness.py --strict` 통과.
# [한계] 부작용 없는 읽기 전용 플래그(--help, --version, 미지원 플래그)만 호출하므로 쓰기 서브커맨드의
#   --dry-run·멱등성이나 도메인 출력 의미 정확성은 각 도구의 자체 테스트로 별도 검증해야 한다.

"""CLI entrypoint and backward-compatible facade for black-box CLI contract auditing."""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

_PACKAGE_ROOT = str(Path(__file__).resolve().parent)
if not sys.path or sys.path[0] != _PACKAGE_ROOT:  # ---- 1
    sys.path[:] = [_PACKAGE_ROOT, *(entry for entry in sys.path if entry != _PACKAGE_ROOT)]

from cli_audit import (  # noqa: E402
    CLI_AUDIT_VERSION,
    CONTROL_CHAR_RUN_PATTERN,
    CSI_ESCAPE_PATTERN,
    DCS_ESCAPE_PATTERN,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_PROBE_TIMEOUT_SECONDS,
    MAX_CONCURRENT_JOBS,
    MAX_PROBE_TIMEOUT_SECONDS,
    OSC_ESCAPE_PATTERN,
    PROBE_UNKNOWN_FLAG,
    SCHEMA_VERSION,
    TERMINAL_ESCAPE_PATTERN,
    TRACEBACK_MARKER,
    AuditConfig,
    AuditReport,
    AuditSummary,
    CancellationToken,
    CheckResult,
    CheckStatus,
    ColorPreference,
    ContractAuditor,
    ExecutableResolver,
    FrozenEnv,
    IncrementalEscapeScanner,
    JsonReportRenderer,
    PathExecutableResolver,
    ProbeOutcome,
    ProbeRequest,
    ProcessProber,
    ResolvedExecutable,
    RuleLevel,
    SubprocessProber,
    TargetReport,
    TerminalColorPolicy,
    TextReportRenderer,
    Verdict,
    build_audit_report,
    build_parser,
    build_probe_env,
    build_probe_request,
    colorize,
    compute_verdict,
    evaluate_help,
    evaluate_help_outcome,
    evaluate_invalid_flag,
    evaluate_invalid_flag_outcome,
    evaluate_no_color,
    evaluate_no_color_outcome,
    evaluate_version,
    evaluate_version_outcome,
    find_terminal_escapes,
    format_timeout_seconds,
    has_unhandled_crash_signature,
    main,
    sanitize_surrogates,
    sanitize_terminal_text,
    should_use_color,
    strip_terminal_escapes,
    terminate_process_tree,
    validate_cli_arguments,
)
from cli_audit import (  # noqa: E402
    extract_preview_line as _extract_preview_line,
)

__version__ = CLI_AUDIT_VERSION
DEFAULT_TIMEOUT = DEFAULT_PROBE_TIMEOUT_SECONDS
INVALID_FLAG = PROBE_UNKNOWN_FLAG
ANSI_ESCAPE_RE = TERMINAL_ESCAPE_PATTERN
OSC_ESCAPE_RE = OSC_ESCAPE_PATTERN
CONTROL_CHARS_RE = CONTROL_CHAR_RUN_PATTERN


def extract_preview_line(
    text: str,
    max_length: int = 80,
    *,
    max_len: int | None = None,
) -> str:
    """Extract first clean preview line accepting both max_length and legacy max_len keywords."""
    effective_limit = max_length if max_len is None else max_len
    return _extract_preview_line(text, max_length=effective_limit)


def resolve_executable(target: str) -> tuple[str | None, str | None]:
    """Resolve target via legacy 2-tuple facade preserving symlink argv[0] per POSIX execvp(3)."""
    resolution = PathExecutableResolver().resolve(target)
    return resolution.invocation_path, resolution.error


def build_clean_env(no_color: bool) -> dict[str, str]:
    """Legacy facade over build_probe_env."""
    return build_probe_env(disable_color=no_color)


def run_probe(
    executable: str,
    probe_arguments: Sequence[str],
    timeout: float,
    no_color: bool,
) -> tuple[int | None, str, str, str | None]:
    """Legacy 4-tuple facade over SubprocessProber."""
    request = build_probe_request(
        executable,
        probe_arguments,
        timeout_seconds=timeout,
        disable_color=no_color,
        use_pty=False,
    )
    outcome = SubprocessProber().probe(request)
    return outcome.exit_code, outcome.stdout, outcome.stderr, outcome.error


def check_help(executable: str, timeout: float) -> CheckResult:
    """Evaluate CLI-01 (--help) via facade aligned with ContractAuditor probe policy."""
    request = build_probe_request(
        executable,
        ("--help",),
        timeout_seconds=timeout,
        disable_color=False,
        use_pty=False,
    )
    return evaluate_help_outcome(SubprocessProber().probe(request))


def check_version(executable: str, timeout: float) -> CheckResult:
    """Evaluate CLI-02 (--version) via facade aligned with ContractAuditor probe policy."""
    request = build_probe_request(
        executable,
        ("--version",),
        timeout_seconds=timeout,
        disable_color=False,
        use_pty=False,
    )
    return evaluate_version_outcome(SubprocessProber().probe(request))


def check_no_color(executable: str, timeout: float, *, use_pty: bool = True) -> CheckResult:
    """Evaluate CLI-03 (NO_COLOR) via facade aligned with ContractAuditor PTY/stderr policy."""
    prober = SubprocessProber()
    baseline_help = prober.probe(
        build_probe_request(
            executable,
            ("--help",),
            timeout_seconds=timeout,
            disable_color=False,
            use_pty=False,
        )
    )
    no_color_help = prober.probe(
        build_probe_request(
            executable,
            ("--help",),
            timeout_seconds=timeout,
            disable_color=True,
            use_pty=use_pty,
        )
    )
    invalid_flag = prober.probe(
        build_probe_request(
            executable,
            (PROBE_UNKNOWN_FLAG,),
            timeout_seconds=timeout,
            disable_color=True,
            use_pty=use_pty,
        )
    )
    baseline_nonempty = baseline_help.error is None and bool(baseline_help.stdout.strip())
    return evaluate_no_color_outcome(
        no_color_help,
        invalid_flag,
        expect_nonempty_stdout=baseline_nonempty,
    )


def check_invalid_flag(executable: str, timeout: float, *, use_pty: bool = True) -> CheckResult:
    """Evaluate CLI-04 (unknown flag) via facade matching AuditConfig default PTY policy."""
    outcome = SubprocessProber().probe(
        build_probe_request(
            executable,
            (PROBE_UNKNOWN_FLAG,),
            timeout_seconds=timeout,
            disable_color=True,
            use_pty=use_pty,
        )
    )
    return evaluate_invalid_flag_outcome(outcome)


def audit_target(target: str, timeout: float, strict: bool) -> TargetReport:
    """Audit one target executable through the legacy ContractAuditor facade."""
    auditor = ContractAuditor(PathExecutableResolver(), SubprocessProber())
    return auditor.audit_target(target, AuditConfig(timeout_seconds=timeout, strict=strict))


def use_color() -> bool:
    """Return automatic terminal color eligibility via legacy alias for should_use_color()."""
    return should_use_color()


def build_payload(reports: Sequence[TargetReport], strict: bool) -> dict[str, object]:
    """Build legacy JSON payload dictionary backed by the typed AuditReport SSOT."""
    audit_report = build_audit_report(reports, strict=strict)
    return JsonReportRenderer().to_payload(audit_report)


def render_text(
    payload: AuditReport | Mapping[str, object],
    color: bool | None = None,
) -> str:
    """Render an AuditReport or legacy mapping payload as sanitized human-readable text."""
    color_enabled = should_use_color() if color is None else color
    return TextReportRenderer().render_payload(payload, color_enabled=color_enabled)


__all__ = [
    "ANSI_ESCAPE_RE",
    "CLI_AUDIT_VERSION",
    "CONTROL_CHARS_RE",
    "CONTROL_CHAR_RUN_PATTERN",
    "CSI_ESCAPE_PATTERN",
    "DCS_ESCAPE_PATTERN",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_PROBE_TIMEOUT_SECONDS",
    "DEFAULT_TIMEOUT",
    "INVALID_FLAG",
    "MAX_CONCURRENT_JOBS",
    "MAX_PROBE_TIMEOUT_SECONDS",
    "OSC_ESCAPE_PATTERN",
    "OSC_ESCAPE_RE",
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
    "__version__",
    "audit_target",
    "build_audit_report",
    "build_clean_env",
    "build_parser",
    "build_payload",
    "build_probe_env",
    "build_probe_request",
    "check_help",
    "check_invalid_flag",
    "check_no_color",
    "check_version",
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
    "render_text",
    "resolve_executable",
    "run_probe",
    "sanitize_surrogates",
    "sanitize_terminal_text",
    "should_use_color",
    "strip_terminal_escapes",
    "terminate_process_tree",
    "use_color",
    "validate_cli_arguments",
]


if __name__ == "__main__":
    sys.exit(main())


# ======== 노트 ========
# 1 패키지 루트 sys.path 인덱스-0 우선 부트스트랩
#   설명: PYTHONSAFEPATH=1 및 오염된 PYTHONPATH(포이즌 경로가 앞선 경우)에서도 _PACKAGE_ROOT를 sys.path[0]에 강제 배치해 CWE-427 임의 모듈 섀도잉을 차단한다.
#   관련: CWE-427 (https://cwe.mitre.org/data/definitions/427.html), NIST SP 800-218 SSDF v1.1, Python sys.path Docs, dev-toolchain decision-26
#   개념: 실행 진입점 경로 격리 · 모듈 섀도잉 방어
