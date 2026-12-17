# ---
# title: cli-audit-rules
# description: 순수 CLI 계약 규칙 평가기(CLI-01~CLI-06) 및 ContractAuditor 오케스트레이터(Zero OS I/O · 포트 기반 취소)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 규칙 계층은 판정 격자 3중 중복, 미등록 판정 fail-open, 7-인자 위치 결합(Boolean Trap),
#   getattr("probe_with_cancel") 리플렉션 우회, 읽기 전용 CancellationToken에 대한 .set() 호출 크래시를 안고 있었다.
#   단일 판정 격자(_reduce_verdicts), 키워드 팩토리(build_probe_request), 일급 포트 취소로 정비한다.
#   참고 도서: 만들면서 배우는 클린아키텍처(Ports & Adapters), 클린 소프트웨어(DIP · ISP · SRP),
#   리팩터링 2판(Extract Function · Remove Flag Argument), 실용주의 프로그래머(DRY), 오브젝트(역할과 협력),
#   소프트웨어 아키텍처 The Hard Parts(Connascence of Position), 유닛 테스팅 단위 테스트(순수 도메인 · 거짓 양성 방지).
#   참고 표준: PEP 544 (https://peps.python.org/pep-0544/), POSIX.1-2024 Shell §2.8.2, FreeBSD sysexits(3),
#   no-color.org, RFC 2119/8174, ISO/IEC 25010:2023 Maintainability, ISO/IEC/IEEE 29119-4, ISTQB CTFL v4.0.1 §4.2.
# [동작] 입력: ProbeOutcome 또는 타깃 목록 + 주입된 ExecutableResolver·ProcessProber·CancellationToken 포트 →
#   처리: CLI-01~CLI-05 순수 규칙 평가, 키워드 기반 ProbeRequest 생성, fail-closed 단일 판정 격자 집계,
#   내부 threading.Event와 외부 읽기 전용 CancellationToken 합성 기반 유계 병렬 실행 →
#   출력: CheckResult, TargetReport, AuditReport 불변 값 객체(OS I/O 직접 호출 0건)
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_properties.py, tests/test_cli_audit_core.py,
#   tests/test_quality_gates_mutation.py(Mutation >= 85%), `arch-fitness.py --strict` 통과.
# [한계] 도메인 내부의 쓰기 서브커맨드 부작용이나 비즈니스 로직 의미 정확성은 블랙박스 프로브 범위 밖이다.

"""Pure CLI contract evaluators (CLI-01..CLI-05) and ContractAuditor orchestrator."""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor

from cli_audit.models import (
    CLI_AUDIT_VERSION,
    DEFAULT_MAX_OUTPUT_BYTES,
    MAX_CONCURRENT_JOBS,
    PROBE_UNKNOWN_FLAG,
    SCHEMA_VERSION,
    AuditConfig,
    AuditReport,
    AuditSummary,
    CancellationToken,
    CheckResult,
    CheckStatus,
    ExecutableResolver,
    ProbeOutcome,
    ProbeRequest,
    ProcessProber,
    RuleLevel,
    TargetReport,
    Verdict,
)
from cli_audit.pipe_rules import evaluate_pipe_json_outcome
from cli_audit.sanitize import (
    extract_preview_line,
    find_terminal_escapes,
    has_unhandled_crash_signature,
)
from cli_audit.schema_rules import (
    evaluate_broken_pipe_outcome,
    evaluate_help_contract_outcome,
    evaluate_pipe_schema_outcome,
)
from cli_runtime import CompositeCancellationToken, await_future_interruptibly

_FIX_HELP = (
    "Print non-empty usage text to stdout and exit 0 on --help without stack traces."
)
_FIX_VERSION = (
    "Support --version emitting `<tool> <semver>` with exit 0 and no unhandled crash."
)
_FIX_NO_COLOR = (
    "Disable ANSI/OSC/C1 escape sequences on stdout and stderr whenever NO_COLOR is non-empty."
)
_FIX_INVALID_FLAG = (
    "Reject unknown options with exit code 2 (or 64), an error message on stderr, and no crash."
)
_FIX_EXECUTABLE = (
    "Ensure the command exists on PATH (or valid path), has +x permission, "
    "and is not a broken symlink."
)


def build_probe_request(  # ---- 1
    executable: str,
    probe_arguments: Sequence[str],
    *,
    timeout_seconds: float,
    disable_color: bool,
    use_pty: bool,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    base_env: Mapping[str, str] | None = None,
) -> ProbeRequest:
    """Build a keyword-only ProbeRequest preventing positional boolean traps."""
    return ProbeRequest(
        executable=executable,
        probe_arguments=tuple(probe_arguments),
        timeout_seconds=timeout_seconds,
        disable_color=disable_color,
        use_pty=use_pty,
        max_output_bytes=max_output_bytes,
        base_env=base_env,
    )


def _is_signal_crash_exit_code(exit_code: int | None) -> bool:  # ---- 2
    """Return True for negative signal exits or POSIX.1-2024 shell 128+signal exits."""
    if exit_code is None:
        return False
    return exit_code < 0 or exit_code > 128


def _has_crash_in_outcome(outcome: ProbeOutcome) -> bool:
    if outcome.streamed_crash_detected:
        return True
    combined_output = f"{outcome.stdout}\n{outcome.stderr}"
    return has_unhandled_crash_signature(combined_output)


def evaluate_help_outcome(outcome: ProbeOutcome) -> CheckResult:
    """Evaluate CLI-01 (--help contract) purely from a ProbeOutcome."""
    exit_code = outcome.exit_code
    if outcome.error is not None:
        return CheckResult(
            "CLI-01",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            outcome.error,
            exit_code,
            remediation_hint=_FIX_HELP,
        )
    if _has_crash_in_outcome(outcome):
        return CheckResult(
            "CLI-01",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "Unhandled crash or traceback during --help",
            exit_code,
            remediation_hint=_FIX_HELP,
        )
    if exit_code != 0:
        return CheckResult(
            "CLI-01",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"--help exited with {exit_code} (expected 0)",
            exit_code,
            remediation_hint=_FIX_HELP,
        )
    stdout_preview = extract_preview_line(outcome.stdout)
    if not stdout_preview:
        return CheckResult(
            "CLI-01",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "--help produced empty stdout",
            exit_code,
            remediation_hint=_FIX_HELP,
        )
    return CheckResult(
        "CLI-01",
        RuleLevel.MUST.value,
        CheckStatus.PASS.value,
        f"--help exit 0 ({stdout_preview})",
        exit_code,
    )


def evaluate_help(
    exit_code: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
    """Evaluate CLI-01 purely from unpacked probe fields."""
    outcome = ProbeOutcome(exit_code=exit_code, stdout=stdout, stderr=stderr, error=error)
    return evaluate_help_outcome(outcome)


def evaluate_version_outcome(outcome: ProbeOutcome) -> CheckResult:  # ---- 3
    """Evaluate CLI-02 (--version contract), promoting unhandled crashes to MUST FAIL."""
    exit_code = outcome.exit_code
    if outcome.error is not None:
        return CheckResult(
            "CLI-02",
            RuleLevel.SHOULD.value,
            CheckStatus.WARN.value,
            outcome.error,
            exit_code,
            remediation_hint=_FIX_VERSION,
        )
    if _has_crash_in_outcome(outcome):
        return CheckResult(
            "CLI-02",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "Unhandled crash or traceback during --version",
            exit_code,
            remediation_hint=_FIX_VERSION,
        )
    if exit_code is not None and _is_signal_crash_exit_code(exit_code):
        signal_number = -exit_code if exit_code < 0 else exit_code - 128
        return CheckResult(
            "CLI-02",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"Process terminated by signal {signal_number} during --version",
            exit_code,
            remediation_hint=_FIX_VERSION,
        )
    if exit_code == 0:
        return _evaluate_zero_exit_version(outcome, exit_code)
    return CheckResult(
        "CLI-02",
        RuleLevel.SHOULD.value,
        CheckStatus.WARN.value,
        f"--version not supported or exited with {exit_code}",
        exit_code,
        remediation_hint=_FIX_VERSION,
    )


def _evaluate_zero_exit_version(outcome: ProbeOutcome, exit_code: int) -> CheckResult:
    stdout_preview = extract_preview_line(outcome.stdout)
    if stdout_preview:
        return CheckResult(
            "CLI-02",
            RuleLevel.SHOULD.value,
            CheckStatus.PASS.value,
            f"--version exit 0 ({stdout_preview})",
            exit_code,
        )
    stderr_preview = extract_preview_line(outcome.stderr)
    if stderr_preview:
        return CheckResult(
            "CLI-02",
            RuleLevel.SHOULD.value,
            CheckStatus.PASS.value,
            f"--version exit 0 via stderr ({stderr_preview})",
            exit_code,
        )
    return CheckResult(
        "CLI-02",
        RuleLevel.SHOULD.value,
        CheckStatus.WARN.value,
        "--version exited with 0 but produced empty output",
        exit_code,
        remediation_hint=_FIX_VERSION,
    )


def evaluate_version(
    exit_code: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
    """Evaluate CLI-02 purely from unpacked probe fields."""
    outcome = ProbeOutcome(exit_code=exit_code, stdout=stdout, stderr=stderr, error=error)
    return evaluate_version_outcome(outcome)


def _count_outcome_escapes(outcome: ProbeOutcome) -> int:
    stdout_escapes = len(find_terminal_escapes(outcome.stdout))
    stderr_escapes = len(find_terminal_escapes(outcome.stderr))
    return max(stdout_escapes + stderr_escapes, outcome.raw_escape_count)


def evaluate_no_color_outcome(
    help_outcome: ProbeOutcome,
    invalid_flag_outcome: ProbeOutcome | None = None,
    *,
    expect_nonempty_stdout: bool = False,
) -> CheckResult:
    """Evaluate CLI-03 across --help (PTY) and invalid-flag outputs per no-color.org."""
    exit_code = help_outcome.exit_code
    if help_outcome.error is not None:
        return CheckResult(
            "CLI-03",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            help_outcome.error,
            exit_code,
            remediation_hint=_FIX_NO_COLOR,
        )
    escape_count = _count_outcome_escapes(help_outcome)
    if invalid_flag_outcome is not None and invalid_flag_outcome.error is None:
        escape_count += _count_outcome_escapes(invalid_flag_outcome)
    if escape_count > 0:
        return CheckResult(
            "CLI-03",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"Detected {escape_count} ANSI/terminal escape sequence(s) while NO_COLOR=1",
            exit_code,
            remediation_hint=_FIX_NO_COLOR,
        )
    has_no_output = not help_outcome.stdout.strip() and not help_outcome.stderr.strip()
    if _is_signal_crash_exit_code(exit_code) and has_no_output:
        return CheckResult(
            "CLI-03",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"--help crashed abnormally (exit {exit_code}) with empty output under NO_COLOR=1",
            exit_code,
            remediation_hint=_FIX_NO_COLOR,
        )
    if expect_nonempty_stdout and not help_outcome.stdout.strip():
        return CheckResult(
            "CLI-03",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "--help produced empty stdout under NO_COLOR=1 despite non-empty baseline output",
            exit_code,
            remediation_hint=_FIX_NO_COLOR,
        )
    return CheckResult(
        "CLI-03",
        RuleLevel.MUST.value,
        CheckStatus.PASS.value,
        "Zero ANSI escape sequences under NO_COLOR=1",
        exit_code,
    )


def evaluate_no_color(
    exit_code: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
    """Evaluate CLI-03 purely from unpacked probe fields."""
    outcome = ProbeOutcome(exit_code=exit_code, stdout=stdout, stderr=stderr, error=error)
    return evaluate_no_color_outcome(outcome)


def _format_invalid_flag_signal_detail(exit_code: int) -> str:
    if exit_code < 0:
        return f"Process terminated by signal {-exit_code} on unknown flag"
    signal_number = exit_code - 128
    return f"Process terminated by shell signal {signal_number} (exit {exit_code}) on unknown flag"


def evaluate_invalid_flag_outcome(outcome: ProbeOutcome) -> CheckResult:
    """Evaluate CLI-04 rejecting exit 0, signals, POSIX shell 126/127/128+N, and panics."""
    exit_code = outcome.exit_code
    if outcome.error is not None:
        return CheckResult(
            "CLI-04",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            outcome.error,
            exit_code,
            remediation_hint=_FIX_INVALID_FLAG,
        )
    if _has_crash_in_outcome(outcome):
        return CheckResult(
            "CLI-04",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "Unhandled Python traceback or panic on unknown flag",
            exit_code,
            remediation_hint=_FIX_INVALID_FLAG,
        )
    if exit_code is None:
        return CheckResult(
            "CLI-04",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "Unknown flag produced no exit code",
            exit_code,
            remediation_hint=_FIX_INVALID_FLAG,
        )
    if _is_signal_crash_exit_code(exit_code):
        return CheckResult(
            "CLI-04",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            _format_invalid_flag_signal_detail(exit_code),
            exit_code,
            remediation_hint=_FIX_INVALID_FLAG,
        )
    if exit_code == 0:
        return CheckResult(
            "CLI-04",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            "Unknown flag exited with 0 (expected non-zero)",
            exit_code,
            remediation_hint=_FIX_INVALID_FLAG,
        )
    if exit_code in (126, 127):
        return CheckResult(
            "CLI-04",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            f"Executable failed to launch with shell exit {exit_code} on unknown flag",
            exit_code,
            remediation_hint=_FIX_INVALID_FLAG,
        )
    classification = "standard usage code" if exit_code in (2, 64) else "non-zero exit"
    return CheckResult(
        "CLI-04",
        RuleLevel.MUST.value,
        CheckStatus.PASS.value,
        f"Unknown flag rejected with exit {exit_code} ({classification})",
        exit_code,
    )


def evaluate_invalid_flag(
    exit_code: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
    """Evaluate CLI-04 purely from unpacked probe fields."""
    outcome = ProbeOutcome(exit_code=exit_code, stdout=stdout, stderr=stderr, error=error)
    return evaluate_invalid_flag_outcome(outcome)


def _reduce_verdicts(verdicts: Sequence[str], *, strict: bool) -> str:
    """Reduce verdicts through the fail-closed lattice (FAIL > WARN(strict->FAIL) > PASS)."""
    has_warn = False
    for verdict in verdicts:
        if verdict == Verdict.PASS.value:
            continue
        if verdict == Verdict.WARN.value:
            has_warn = True
        else:
            return Verdict.FAIL.value
    if has_warn:
        return Verdict.FAIL.value if strict else Verdict.WARN.value
    return Verdict.PASS.value


_CHECK_STATUS_TO_VERDICT: Mapping[str, str] = {
    CheckStatus.PASS.value: Verdict.PASS.value,
    CheckStatus.SKIP.value: Verdict.PASS.value,
    CheckStatus.WARN.value: Verdict.WARN.value,
    CheckStatus.FAIL.value: Verdict.FAIL.value,
}


def compute_verdict(checks: Sequence[CheckResult], strict: bool) -> str:
    """Compute PASS/WARN/FAIL from check results fail-closed via the single Verdict lattice SSOT."""
    mapped_verdicts = [
        _CHECK_STATUS_TO_VERDICT.get(check.status, Verdict.FAIL.value)
        for check in checks
    ]
    return _reduce_verdicts(mapped_verdicts, strict=strict)


def _effective_target_verdict(report: TargetReport, strict: bool) -> str:
    if report.checks:
        return compute_verdict(report.checks, strict=strict)
    return _reduce_verdicts((report.verdict,), strict=strict)


def _tally_check_statuses(reports: Sequence[TargetReport]) -> AuditSummary:
    counts = {
        CheckStatus.PASS.value: 0,
        CheckStatus.WARN.value: 0,
        CheckStatus.FAIL.value: 0,
        CheckStatus.SKIP.value: 0,
    }
    for report in reports:
        for check in report.checks:
            if check.status in counts:
                counts[check.status] += 1
    return AuditSummary(
        targets=len(reports),
        passed=counts[CheckStatus.PASS.value],
        warn=counts[CheckStatus.WARN.value],
        fail=counts[CheckStatus.FAIL.value],
        skip=counts[CheckStatus.SKIP.value],
    )


def build_audit_report(reports: Sequence[TargetReport], strict: bool) -> AuditReport:  # ---- 4
    """Aggregate TargetReports into a consistent, typed AuditReport without dict pollution."""
    normalized_reports = tuple(
        TargetReport(
            target=report.target,
            resolved_path=report.resolved_path,
            verdict=_effective_target_verdict(report, strict=strict),
            checks=report.checks,
        )
        for report in reports
    )
    target_verdicts = [report.verdict for report in normalized_reports]
    overall_verdict = _reduce_verdicts(target_verdicts, strict=strict)
    return AuditReport(
        schema_version=SCHEMA_VERSION,
        tool="cli-audit",
        version=CLI_AUDIT_VERSION,
        strict=strict,
        verdict=overall_verdict,
        summary=_tally_check_statuses(normalized_reports),
        results=normalized_reports,
    )


def _build_unresolvable_report(target: str, detail: str) -> TargetReport:
    skipped_checks = (
        CheckResult(
            "CLI-01",
            RuleLevel.MUST.value,
            CheckStatus.SKIP.value,
            "Skipped: target not executable",
        ),
        CheckResult(
            "CLI-02",
            RuleLevel.SHOULD.value,
            CheckStatus.SKIP.value,
            "Skipped: target not executable",
        ),
        CheckResult(
            "CLI-03",
            RuleLevel.MUST.value,
            CheckStatus.SKIP.value,
            "Skipped: target not executable",
        ),
        CheckResult(
            "CLI-04",
            RuleLevel.MUST.value,
            CheckStatus.SKIP.value,
            "Skipped: target not executable",
        ),
        CheckResult(
            "CLI-05",
            RuleLevel.MUST.value,
            CheckStatus.FAIL.value,
            detail,
            remediation_hint=_FIX_EXECUTABLE,
        ),
    )
    return TargetReport(
        target=target,
        resolved_path=None,
        verdict=Verdict.FAIL.value,
        checks=skipped_checks,
    )


class ContractAuditor:
    """Pure orchestrator delegating OS resolution and cancellable probing to injected ports."""

    def __init__(self, resolver: ExecutableResolver, prober: ProcessProber) -> None:
        self._resolver = resolver
        self._prober = prober

    def _run_probe(
        self,
        request: ProbeRequest,
        cancel_event: CancellationToken | None,
    ) -> ProbeOutcome:
        if cancel_event is not None and cancel_event.is_set():
            return ProbeOutcome(None, "", "", "Probe cancelled")
        return self._prober.probe(request, cancel_event=cancel_event)

    def _build_request(
        self,
        invocation: str,
        probe_arguments: Sequence[str],
        config: AuditConfig,
        *,
        disable_color: bool,
        use_pty: bool,
        base_env: Mapping[str, str] | None,
    ) -> ProbeRequest:
        return build_probe_request(
            invocation,
            probe_arguments,
            timeout_seconds=config.timeout_seconds,
            disable_color=disable_color,
            use_pty=use_pty,
            max_output_bytes=config.max_output_bytes,
            base_env=base_env,
        )

    def _execute_target_probes(
        self,
        invocation: str,
        config: AuditConfig,
        base_env: Mapping[str, str] | None,
        cancel_event: CancellationToken | None,
    ) -> tuple[ProbeOutcome, ProbeOutcome, ProbeOutcome, ProbeOutcome]:
        help_request = self._build_request(
            invocation,
            ("--help",),
            config,
            disable_color=False,
            use_pty=False,
            base_env=base_env,
        )
        version_request = self._build_request(
            invocation,
            ("--version",),
            config,
            disable_color=False,
            use_pty=False,
            base_env=base_env,
        )
        no_color_help_request = self._build_request(
            invocation,
            ("--help",),
            config,
            disable_color=True,
            use_pty=config.use_pty_for_no_color,
            base_env=base_env,
        )
        invalid_flag_request = self._build_request(
            invocation,
            (PROBE_UNKNOWN_FLAG,),
            config,
            disable_color=True,
            use_pty=config.use_pty_for_no_color,
            base_env=base_env,
        )
        return (
            self._run_probe(help_request, cancel_event),
            self._run_probe(version_request, cancel_event),
            self._run_probe(no_color_help_request, cancel_event),
            self._run_probe(invalid_flag_request, cancel_event),
        )

    def _resolve_target_pipe_probe_args(self, target: str, config: AuditConfig) -> tuple[str, ...]:
        for mapped_target, mapped_args in config.target_pipe_probes:
            if mapped_target == target:
                return mapped_args
        return config.pipe_probe_args

    def _append_optional_checks(
        self,
        checks_list: list[CheckResult],
        *,
        target: str,
        invocation: str,
        help_outcome: ProbeOutcome,
        config: AuditConfig,
        base_env: Mapping[str, str] | None,
        cancel_event: CancellationToken | None,
    ) -> None:
        effective_pipe_args = self._resolve_target_pipe_probe_args(target, config)
        pipe_normal_exit: int | None = None
        if effective_pipe_args:
            pipe_request = self._build_request(
                invocation, effective_pipe_args, config, disable_color=True, use_pty=False, base_env=base_env
            )
            pipe_outcome = self._run_probe(pipe_request, cancel_event)
            pipe_normal_exit = pipe_outcome.exit_code
            checks_list.append(evaluate_pipe_json_outcome(pipe_outcome))
            checks_list.append(evaluate_pipe_schema_outcome(pipe_outcome))
        if config.check_help_contract:
            checks_list.append(evaluate_help_contract_outcome(help_outcome))
        if config.check_broken_pipe:
            probe_specs: list[tuple[tuple[str, ...], frozenset[int]]] = [(("--help",), frozenset({141, -13}))]
            if effective_pipe_args:
                pipe_allowed = (
                    frozenset({141, -13, pipe_normal_exit})
                    if pipe_normal_exit not in (None, 0)
                    else frozenset({141, -13})
                )
                probe_specs.append((tuple(effective_pipe_args), pipe_allowed))
            broken_pipe_result: CheckResult | None = None
            for probe_args, allowed_codes in probe_specs:
                broken_pipe_request = ProbeRequest(
                    executable=invocation,
                    probe_arguments=probe_args,
                    timeout_seconds=config.timeout_seconds,
                    disable_color=True,
                    use_pty=False,
                    max_output_bytes=config.max_output_bytes,
                    base_env=base_env,
                    close_stdout=True,
                )
                broken_pipe_result = evaluate_broken_pipe_outcome(
                    self._run_probe(broken_pipe_request, cancel_event),
                    allowed_exit_codes=allowed_codes,
                )
                if broken_pipe_result.status != CheckStatus.PASS.value:
                    break
            assert broken_pipe_result is not None
            checks_list.append(broken_pipe_result)

    def audit_target(
        self,
        target: str,
        config: AuditConfig,
        base_env: Mapping[str, str] | None = None,
        cancel_event: CancellationToken | None = None,
    ) -> TargetReport:
        """Audit a single executable target against CLI-01 through CLI-09."""
        resolution = self._resolver.resolve(target, env=base_env)
        if not resolution.is_executable or resolution.invocation_path is None:
            detail = resolution.error or f"Unresolvable target: {target}"
            return _build_unresolvable_report(target, detail)

        help_outcome, version_outcome, no_color_help_outcome, invalid_flag_outcome = (
            self._execute_target_probes(resolution.invocation_path, config, base_env, cancel_event)
        )
        baseline_help_nonempty = help_outcome.error is None and bool(help_outcome.stdout.strip())
        checks_list: list[CheckResult] = [
            evaluate_help_outcome(help_outcome),
            evaluate_version_outcome(version_outcome),
            evaluate_no_color_outcome(
                no_color_help_outcome,
                invalid_flag_outcome,
                expect_nonempty_stdout=baseline_help_nonempty,
            ),
            evaluate_invalid_flag_outcome(invalid_flag_outcome),
            CheckResult(
                "CLI-05",
                RuleLevel.MUST.value,
                CheckStatus.PASS.value,
                f"Resolved executable: {resolution.canonical_path}",
            ),
        ]
        self._append_optional_checks(
            checks_list,
            target=target,
            invocation=resolution.invocation_path,
            help_outcome=help_outcome,
            config=config,
            base_env=base_env,
            cancel_event=cancel_event,
        )
        checks = tuple(checks_list)
        return TargetReport(
            target=target,
            resolved_path=resolution.canonical_path,
            verdict=compute_verdict(checks, strict=config.strict),
            checks=checks,
        )

    def audit_many(
        self,
        targets: Sequence[str],
        config: AuditConfig,
        base_env: Mapping[str, str] | None = None,
        cancel_event: CancellationToken | None = None,
    ) -> AuditReport:
        """Audit multiple targets deterministically with optional bounded concurrency (AE-05)."""
        frozen_env = None if base_env is None else dict(base_env)
        worker_count = max(1, min(config.jobs, MAX_CONCURRENT_JOBS, len(targets) or 1))
        if worker_count == 1 or len(targets) <= 1:
            reports = [
                self.audit_target(target, config, base_env=frozen_env, cancel_event=cancel_event)
                for target in targets
            ]
            return build_audit_report(reports, strict=config.strict)
        internal_cancel = threading.Event()
        active_cancel = CompositeCancellationToken(internal_cancel, cancel_event)
        executor = ThreadPoolExecutor(max_workers=worker_count)
        try:
            futures = [
                executor.submit(self.audit_target, target, config, frozen_env, active_cancel)
                for target in targets
            ]
            reports = [await_future_interruptibly(future) for future in futures]
        except BaseException:
            internal_cancel.set()
            executor.shutdown(wait=True, cancel_futures=True)
            raise
        executor.shutdown(wait=True)
        return build_audit_report(reports, strict=config.strict)


# ======== 노트 ========
# 1 키워드 전용 ProbeRequest 팩토리
#   설명: 키워드 전용 build_probe_request로 7-인자 위치 결합(Boolean Trap)을 제거한다.
#   관련: 리팩터링 2판(Remove Flag Argument), 소프트웨어 아키텍처 The Hard Parts(Connascence of Position)
#   개념: 위치 결합 제거 · 키워드 전용 API
# 2 POSIX 셸 시그널·실행 오류 종료 코드 분류
#   설명: 126(실행 불가), 127(명령 없음), >128(128+시그널 종료)과 음수 시그널은 정상 거부가 아닌 치명 오류로 판정한다.
#   관련: POSIX.1-2024 Shell §2.8.2, FreeBSD sysexits(3)
#   개념: 종료 코드 계약 · 크래시 판별
# 3 --version 미처리 크래시 MUST FAIL 승격
#   설명: CLI-02 자체는 SHOULD 규칙이나 --version 실행 중 미처리 트레이스백·패닉·시그널 크래시는 WARN이 아닌 MUST FAIL로 승격한다.
#   관련: docs/cli-standards/01-canonical-cli-standards.md §2.1, RFC 2119 MUST NOT
#   개념: 심각도 승격 · 크래시 불허
# 4 단일 판정 격자 SSOT 및 AuditSummary 분리
#   설명: _reduce_verdicts와 _CHECK_STATUS_TO_VERDICT 화이트리스트로 미등록 판정·오염된 체크 상태의 fail-open을 차단한다.
#   관련: 실용주의 프로그래머(DRY), 오브젝트(역할과 책임), 유닛 테스팅 단위 테스트, ISO/IEC/IEEE 29119-4, cli_audit/models.py
#   개념: SSOT · Fail-Closed 판정 격자
