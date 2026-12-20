# ---
# title: test-cli-audit-core
# description: cli_audit 핵심 규칙(rules)·살균(sanitize)·렌더(render)·포트 계약·파사드 동치성 고살상률 단위 및 회귀 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-20'
# ---
# [왜] cli_audit 도메인 핵심(rules, sanitize, render, models, resolver, cli-audit.py 파사드)의 모든 분기와
#   Round 2~4 결함(포트 취소 계약, 파사드 3종 판정 역전 및 전체 공개 심볼, 다중 행 OSC/DCS 살균,
#   ECMA-48 경계값·멀티셋 병합, NO_COLOR 전 필드 살균, compute_verdict fail-closed 판정,
#   해시 가능 ProbeRequest, 직렬/병렬 워커 상한)을 >= 85% 실제 Mutation Score 수준으로 검증한다.
#   참고 도서: 유닛 테스팅 단위 테스트(Vladimir Khorikov), 리팩터링 2판, 만들면서 배우는 클린아키텍처.
#   참고 표준: PEP 544, ECMA-48 ISO/IEC 6429, no-color.org, CWE-150, ISO/IEC 25010:2023,
#   ISO/IEC/IEEE 29119-4, ISTQB CTFL v4.0.1 §4.2.
# [동작] 입력: 순수 값 객체, 모의 포트(FakeResolver/FakeProber/ReadOnlyCancelToken), 임시 합성 CLI →
#   처리: 규칙 평가기·ECMA-48 상태기계·렌더러·파사드 동치성·취소 포트 계약을 전 분기 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_cli_audit_core.py -v`, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 실시간 OS 시그널·TOCTOU 카오스 시나리오는 tests/test_fault_injection.py, tests/test_concurrency_and_signals.py에서 별도 검증한다.

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor as RealThreadPoolExecutor
from pathlib import Path
from unittest import mock

import cli_audit
from cli_audit import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_PROBE_TIMEOUT_SECONDS,
    MAX_CONCURRENT_JOBS,
    MAX_PROBE_TIMEOUT_SECONDS,
    SCHEMA_VERSION,
    TERMINAL_ESCAPE_PATTERN,
    AuditConfig,
    AuditReport,
    AuditSummary,
    CancellationToken,
    CheckResult,
    ColorPreference,
    ContractAuditor,
    FrozenEnv,
    IncrementalEscapeScanner,
    JsonReportRenderer,
    PathExecutableResolver,
    ProbeOutcome,
    ProbeRequest,
    ResolvedExecutable,
    SubprocessProber,
    TargetReport,
    TerminalColorPolicy,
    TextReportRenderer,
    build_audit_report,
    build_probe_env,
    colorize,
    compute_verdict,
    evaluate_help,
    evaluate_help_outcome,
    evaluate_invalid_flag,
    evaluate_invalid_flag_outcome,
    evaluate_no_color,
    evaluate_no_color_outcome,
    evaluate_version,
    extract_preview_line,
    find_terminal_escapes,
    format_timeout_seconds,
    has_unhandled_crash_signature,
    sanitize_surrogates,
    sanitize_terminal_text,
    should_use_color,
    strip_terminal_escapes,
)
from cli_audit.sanitize import count_raw_terminal_escapes
from tests.support import (
    CLI_AUDIT_SCRIPT,
    REPO_ROOT,
    DummyStream,
    FakeProber,
    FakeResolver,
    ReadOnlyCancelToken,
    make_script,
)


def _load_facade_module() -> object:
    spec = importlib.util.spec_from_file_location("cli_audit_facade_under_test", CLI_AUDIT_SCRIPT)
    assert spec is not None and spec.loader is not None
    facade_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(facade_module)
    return facade_module


class CliAuditCoreContractTests(unittest.TestCase):
    """Exhaustive pure unit assertions killing non-equivalent mutants in cli_audit."""

    def test_evaluate_help_all_branches_and_hints(self) -> None:
        err_result = evaluate_help(None, "", "", "Timed out")
        self.assertEqual((err_result.rule_id, err_result.level, err_result.status, err_result.detail), ("CLI-01", "MUST", "FAIL", "Timed out"))
        self.assertIsNotNone(err_result.remediation_hint)

        tb_stdout = evaluate_help(0, "Traceback (most recent call last):\nValueError", "", None)
        self.assertEqual(tb_stdout.status, "FAIL")
        self.assertIn("traceback", tb_stdout.detail.lower())

        tb_stderr = evaluate_help(0, "Usage: ok", "Traceback (most recent call last):\nErr", None)
        self.assertEqual(tb_stderr.status, "FAIL")

        streamed_crash = evaluate_help_outcome(ProbeOutcome(0, "Usage: ok", "", streamed_crash_detected=True))
        self.assertEqual(streamed_crash.status, "FAIL")

        nonzero = evaluate_help(1, "Usage: ok", "", None)
        self.assertEqual((nonzero.status, nonzero.exit_code), ("FAIL", 1))
        self.assertIn("exited with 1", nonzero.detail)

        empty_out = evaluate_help(0, "   \n\x1b[31m\x1b[0m", "", None)
        self.assertEqual(empty_out.status, "FAIL")
        self.assertIn("empty stdout", empty_out.detail)

        ok_result = evaluate_help(0, "\n  Usage: demo [opts]  \n", "", None)
        self.assertEqual((ok_result.status, ok_result.exit_code), ("PASS", 0))
        self.assertEqual(ok_result.detail, "--help exit 0 (Usage: demo [opts])")
        self.assertIsNone(ok_result.remediation_hint)

    def test_evaluate_version_all_branches_including_ec15_crash_promotion(self) -> None:
        err_result = evaluate_version(None, "", "", "exec failed")
        self.assertEqual((err_result.rule_id, err_result.level, err_result.status), ("CLI-02", "SHOULD", "WARN"))

        self.assertEqual(evaluate_version(0, "", "Traceback (most recent call last):\nBoom", None).status, "FAIL")
        self.assertEqual(evaluate_version(101, "", "thread 'main' panicked at src/main.rs:1", None).level, "MUST")
        self.assertEqual(evaluate_version(2, "", "panic: nil pointer\ngoroutine 1 [running]:", None).status, "FAIL")

        sig_neg_one = evaluate_version(-1, "", "", None)
        self.assertEqual((sig_neg_one.level, sig_neg_one.status), ("MUST", "FAIL"))
        self.assertIn("signal 1", sig_neg_one.detail)
        self.assertIn("signal 11", evaluate_version(-11, "", "", None).detail)
        self.assertIn("signal 1", evaluate_version(129, "", "", None).detail)
        self.assertIn("signal 11", evaluate_version(139, "", "", None).detail)

        self.assertEqual(evaluate_version(None, "", "", None).status, "WARN")
        self.assertEqual(evaluate_version(128, "", "", None).status, "WARN")

        out_pass = evaluate_version(0, "demo 1.2.3\n", "", None)
        self.assertEqual((out_pass.level, out_pass.status, out_pass.detail), ("SHOULD", "PASS", "--version exit 0 (demo 1.2.3)"))

        stderr_pass = evaluate_version(0, "", "java version 21\n", None)
        self.assertEqual((stderr_pass.level, stderr_pass.status), ("SHOULD", "PASS"))
        self.assertIn("via stderr", stderr_pass.detail)

        self.assertIn("empty output", evaluate_version(0, "", "", None).detail)
        self.assertIn("exited with 2", evaluate_version(2, "", "unknown", None).detail)

    def test_evaluate_no_color_all_branches_including_ec08(self) -> None:
        err_result = evaluate_no_color(None, "", "", "timeout")
        self.assertEqual((err_result.rule_id, err_result.status, err_result.detail), ("CLI-03", "FAIL", "timeout"))

        csi_fail = evaluate_no_color(0, "\x1b[31mred\x1b[0m", "", None)
        self.assertEqual(csi_fail.status, "FAIL")
        self.assertIn("2 ANSI", csi_fail.detail)
        self.assertEqual(evaluate_no_color(0, "\x9b31mred", "", None).status, "FAIL")
        self.assertEqual(evaluate_no_color(0, "", "\x1b]8;;https://example.test\x07link\x1b]8;;\x07", None).status, "FAIL")
        self.assertEqual(evaluate_no_color_outcome(ProbeOutcome(0, "plain", "", raw_escape_count=1)).status, "FAIL")

        invalid_flag_leak = evaluate_no_color_outcome(
            ProbeOutcome(0, "Usage: ok\n", ""),
            ProbeOutcome(2, "", "\x1b[31merror\x1b[0m"),
        )
        self.assertEqual(invalid_flag_leak.status, "FAIL")

        invalid_flag_errored = evaluate_no_color_outcome(
            ProbeOutcome(0, "Usage: ok\n", ""),
            ProbeOutcome(None, "", "\x1b[31mignored", error="timed out"),
        )
        self.assertEqual(invalid_flag_errored.status, "PASS")

        self.assertEqual(evaluate_no_color(-1, "", "", None).status, "FAIL")
        self.assertEqual(evaluate_no_color(129, "   ", "\n", None).status, "FAIL")
        self.assertEqual(evaluate_no_color(None, "", "", None).status, "PASS")
        self.assertEqual(evaluate_no_color(-11, "plain text", "", None).status, "PASS")

        clean = evaluate_no_color(0, "Usage: clean\n", "", None)
        self.assertEqual((clean.status, clean.exit_code), ("PASS", 0))
        self.assertIn("Zero ANSI", clean.detail)

        unexpected_empty = evaluate_no_color_outcome(ProbeOutcome(0, "   \n", ""), expect_nonempty_stdout=True)
        self.assertEqual(unexpected_empty.status, "FAIL")
        self.assertIn("empty stdout", unexpected_empty.detail)
        self.assertEqual(evaluate_no_color_outcome(ProbeOutcome(0, "Usage: clean\n", ""), expect_nonempty_stdout=True).status, "PASS")

    def test_evaluate_invalid_flag_all_branches_including_ec09_and_wa05(self) -> None:
        self.assertEqual(evaluate_invalid_flag(None, "", "", "spawn error").status, "FAIL")
        self.assertEqual(evaluate_invalid_flag(2, "Traceback (most recent call last):\nErr", "", None).status, "FAIL")
        self.assertEqual(evaluate_invalid_flag(None, "", "", None).status, "FAIL")

        sigabrt_direct = evaluate_invalid_flag(-6, "", "", None)
        self.assertEqual(sigabrt_direct.status, "FAIL")
        self.assertIn("signal 1", evaluate_invalid_flag(-1, "", "", None).detail)
        self.assertIn("signal 6", sigabrt_direct.detail)

        zero_exit = evaluate_invalid_flag(0, "", "", None)
        self.assertEqual(zero_exit.status, "FAIL")
        self.assertNotIn("signal", zero_exit.detail)
        self.assertIn("exited with 0", zero_exit.detail)

        for shell_bad in (126, 127):
            bad_result = evaluate_invalid_flag(shell_bad, "", "", None)
            self.assertEqual(bad_result.status, "FAIL")
            self.assertIn(f"shell exit {shell_bad}", bad_result.detail)

        self.assertIn("shell signal 1", evaluate_invalid_flag(129, "", "", None).detail)
        sigabrt_shell = evaluate_invalid_flag(134, "", "", None)
        self.assertEqual(sigabrt_shell.status, "FAIL")
        self.assertIn("shell signal 6", sigabrt_shell.detail)
        self.assertIn("shell signal 11", evaluate_invalid_flag(139, "", "", None).detail)
        self.assertEqual(evaluate_invalid_flag(128, "", "err", None).status, "PASS")

        for std_code in (2, 64):
            standard_result = evaluate_invalid_flag(std_code, "", "bad flag", None)
            self.assertEqual(standard_result.status, "PASS")
            self.assertIn("standard usage code", standard_result.detail)

        exit_one = evaluate_invalid_flag(1, "", "bad flag", None)
        self.assertEqual(exit_one.status, "PASS")
        self.assertIn("non-zero exit", exit_one.detail)
        self.assertEqual(evaluate_invalid_flag_outcome(ProbeOutcome(2, "", "err")).status, "PASS")

    def test_verdict_ssot_report_aggregation_fail_closed_and_immutability(self) -> None:
        pass_check = CheckResult("CLI-01", "MUST", "PASS", "ok", 0)
        warn_check = CheckResult("CLI-02", "SHOULD", "WARN", "no version", 2)
        fail_check = CheckResult("CLI-03", "MUST", "FAIL", "leak", 0)
        skip_check = CheckResult("CLI-04", "MUST", "SKIP", "skipped")
        bogus_check = CheckResult("CLI-99", "MUST", "TARGETS", "bogus")

        self.assertEqual(compute_verdict([], strict=False), "PASS")
        self.assertEqual(compute_verdict([pass_check, skip_check], strict=True), "PASS")
        self.assertEqual(compute_verdict([pass_check, warn_check], strict=False), "WARN")
        self.assertEqual(compute_verdict([pass_check, warn_check], strict=True), "FAIL")
        self.assertEqual(compute_verdict([warn_check, fail_check], strict=False), "FAIL")

        warn_report = TargetReport("tool-w", "/bin/w", "WARN", [pass_check, warn_check])
        self.assertIsInstance(warn_report.checks, tuple)
        self.assertIsInstance(hash(warn_report), int)

        strict_audit = build_audit_report([warn_report], strict=True)
        self.assertEqual((strict_audit.verdict, strict_audit.results[0].verdict), ("FAIL", "FAIL"))
        self.assertEqual(strict_audit.summary.to_dict(), {"targets": 1, "pass": 1, "warn": 1, "fail": 0, "skip": 0})

        self.assertEqual(build_audit_report([TargetReport("ew", "/bin/ew", "WARN", ())], strict=False).verdict, "WARN")
        self.assertEqual(build_audit_report([TargetReport("ew", "/bin/ew", "WARN", ())], strict=True).verdict, "FAIL")
        self.assertEqual(build_audit_report([TargetReport("ef", None, "FAIL", ())], strict=False).verdict, "FAIL")
        self.assertEqual(build_audit_report([TargetReport("ep", "/bin/ep", "PASS", ())], strict=False).verdict, "PASS")

        # Round 2 Finding 5 & Round 4 Finding 1: unknown verdicts/statuses MUST fail CLOSED to FAIL
        unknown_audit = build_audit_report([TargetReport("unk", "/bin/unk", "UNKNOWN_BOGUS", ())], strict=True)
        self.assertEqual(unknown_audit.verdict, "FAIL")
        self.assertEqual(unknown_audit.results[0].verdict, "FAIL")

        corrupted_check = CheckResult("CLI-99", "MUST", "ERROR", "corrupted status")
        self.assertEqual(compute_verdict([corrupted_check], strict=False), "FAIL")
        self.assertEqual(compute_verdict([corrupted_check], strict=True), "FAIL")
        self.assertEqual(compute_verdict([bogus_check], strict=False), "FAIL")
        standalone_bogus = build_audit_report([TargetReport("t", "/bin/t", "PASS", (corrupted_check,))], strict=False)
        self.assertEqual((standalone_bogus.verdict, standalone_bogus.results[0].verdict), ("FAIL", "FAIL"))
        preserved_fail = build_audit_report([TargetReport("t", "/bin/t", "FAIL", (corrupted_check,))], strict=True)
        self.assertEqual((preserved_fail.verdict, preserved_fail.results[0].verdict), ("FAIL", "FAIL"))

        bogus_audit = build_audit_report([TargetReport("tool-b", "/bin/b", "PASS", [bogus_check, skip_check, fail_check])], strict=False)
        self.assertEqual((bogus_audit.summary.targets, bogus_audit.summary.fail, bogus_audit.summary.skip), (1, 1, 1))

    def test_models_constants_frozen_env_and_defaults(self) -> None:
        self.assertEqual(SCHEMA_VERSION, 1)
        self.assertEqual(DEFAULT_PROBE_TIMEOUT_SECONDS, 5.0)
        self.assertEqual(MAX_PROBE_TIMEOUT_SECONDS, 3600.0)
        self.assertEqual(DEFAULT_MAX_OUTPUT_BYTES, 1048576)
        self.assertEqual(MAX_CONCURRENT_JOBS, 32)

        req_a = ProbeRequest("/bin/echo", ["--help"], base_env={"B": "2", "A": "1"})
        req_b = ProbeRequest("/bin/echo", ("--help",), base_env={"A": "1", "B": "2"})
        assert isinstance(req_a.base_env, FrozenEnv)
        self.assertEqual(req_a.base_env["A"], "1")
        self.assertEqual(req_a.base_env["B"], "2")
        self.assertEqual(len(req_a.base_env), 2)
        self.assertEqual(list(req_a.base_env), ["A", "B"])
        self.assertEqual(req_a, req_b)
        self.assertEqual(hash(req_a), hash(req_b))
        self.assertEqual(repr(req_a.base_env), "FrozenEnv({'A': '1', 'B': '2'})")

        default_outcome = ProbeOutcome(0, "", "")
        self.assertEqual(default_outcome.raw_escape_count, 0)
        self.assertFalse(default_outcome.truncated)
        self.assertFalse(default_outcome.streamed_crash_detected)

        default_config = AuditConfig()
        self.assertEqual(default_config.jobs, 1)
        self.assertFalse(default_config.strict)
        self.assertTrue(default_config.use_pty_for_no_color)

        alias_check = CheckResult("CLI-01", "MUST", "PASS", "ok", returncode=7)
        self.assertEqual((alias_check.exit_code, alias_check.returncode), (7, 7))
        explicit_check = CheckResult("CLI-01", "MUST", "FAIL", "bad", 2, returncode=9)
        self.assertEqual((explicit_check.exit_code, explicit_check.returncode), (2, 2))

        self.assertTrue(ResolvedExecutable("/a", "/b", None).is_executable)
        self.assertFalse(ResolvedExecutable(None, "/b", None).is_executable)
        self.assertFalse(ResolvedExecutable("/a", None, None).is_executable)
        self.assertFalse(ResolvedExecutable("/a", "/b", "err").is_executable)

    def test_contract_auditor_empty_baseline_help_and_executor_bounds(self) -> None:
        resolver = FakeResolver(
            {
                "empty-help": ResolvedExecutable("/bin/empty-help", "/bin/empty-help", None),
                "ok-tool": ResolvedExecutable("/bin/ok-tool", "/bin/ok-tool", None),
                "drop-nocolor": ResolvedExecutable("/bin/drop-nocolor", "/bin/drop-nocolor", None),
            }
        )
        prober = FakeProber(
            {
                ("/bin/empty-help", ("--help",), False): ProbeOutcome(1, "", ""),
                ("/bin/empty-help", ("--version",), False): ProbeOutcome(0, "1.0\n", ""),
                ("/bin/empty-help", ("--help",), True): ProbeOutcome(1, "", ""),
                ("/bin/empty-help", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
                ("/bin/ok-tool", ("--help",), False): ProbeOutcome(0, "Usage: ok\n", ""),
                ("/bin/ok-tool", ("--version",), False): ProbeOutcome(0, "ok 1.0\n", ""),
                ("/bin/ok-tool", ("--help",), True): ProbeOutcome(0, "Usage: ok\n", ""),
                ("/bin/ok-tool", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
                ("/bin/drop-nocolor", ("--help",), False): ProbeOutcome(0, "Usage: ok\n", ""),
                ("/bin/drop-nocolor", ("--version",), False): ProbeOutcome(0, "ok 1.0\n", ""),
                ("/bin/drop-nocolor", ("--help",), True): ProbeOutcome(0, "", ""),
                ("/bin/drop-nocolor", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
            }
        )
        auditor = ContractAuditor(resolver, prober)
        empty_report = auditor.audit_target("empty-help", AuditConfig())
        statuses = {check.rule_id: check.status for check in empty_report.checks}
        self.assertEqual((statuses["CLI-01"], statuses["CLI-03"]), ("FAIL", "PASS"))
        drop_report = auditor.audit_target("drop-nocolor", AuditConfig())
        drop_statuses = {check.rule_id: check.status for check in drop_report.checks}
        self.assertEqual((drop_statuses["CLI-01"], drop_statuses["CLI-03"]), ("PASS", "FAIL"))

        recorded_max_workers: list[int] = []

        def _spy_executor(*, max_workers: int) -> RealThreadPoolExecutor:
            recorded_max_workers.append(max_workers)
            return RealThreadPoolExecutor(max_workers=max_workers)

        with mock.patch("cli_audit.rules.ThreadPoolExecutor", side_effect=_spy_executor):
            zero_jobs_report = auditor.audit_many(["ok-tool", "ok-tool"], AuditConfig(jobs=0))
            self.assertEqual((zero_jobs_report.verdict, zero_jobs_report.summary.targets), ("PASS", 2))
            auditor.audit_many(["ok-tool", "ok-tool"], AuditConfig(jobs=1))
            auditor.audit_many(["ok-tool"], AuditConfig(jobs=4))
            self.assertEqual(recorded_max_workers, [])
            auditor.audit_many(["ok-tool", "ok-tool", "ok-tool"], AuditConfig(jobs=2))
            auditor.audit_many(["ok-tool", "ok-tool"], AuditConfig(jobs=8))
            auditor.audit_many(["ok-tool"] * 40, AuditConfig(jobs=99))
        self.assertEqual(recorded_max_workers, [2, 2, MAX_CONCURRENT_JOBS])

    def test_contract_auditor_port_cancel_readonly_token_and_hashable_request(self) -> None:
        # Round 2 Finding 7: ProbeRequest with base_env dict must be immutable & hashable
        req_a = ProbeRequest("/bin/echo", ["--help"], base_env={"B": "2", "A": "1"})
        req_b = ProbeRequest("/bin/echo", ("--help",), base_env={"A": "1", "B": "2"})
        self.assertIsInstance(req_a.base_env, FrozenEnv)
        self.assertEqual(req_a, req_b)
        self.assertEqual(hash(req_a), hash(req_b))
        self.assertEqual(repr(req_a.base_env), "FrozenEnv({'A': '1', 'B': '2'})")

        resolver = FakeResolver(
            {
                "alias-tool": ResolvedExecutable("/usr/local/bin/alias-tool", "/opt/real/busybox", None),
                "broken-tool": ResolvedExecutable(None, None, "Broken symlink: broken-tool"),
                "empty-err-tool": ResolvedExecutable("/bin/nope", None, ""),
            }
        )
        prober = FakeProber(
            {
                ("/usr/local/bin/alias-tool", ("--help",), False): ProbeOutcome(0, "Usage: alias-tool\n", ""),
                ("/usr/local/bin/alias-tool", ("--version",), False): ProbeOutcome(0, "alias-tool 1.0\n", ""),
                ("/usr/local/bin/alias-tool", ("--help",), True): ProbeOutcome(0, "Usage: alias-tool\n", ""),
                ("/usr/local/bin/alias-tool", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
            }
        )
        auditor = ContractAuditor(resolver, prober)
        report_serial = auditor.audit_many(["alias-tool", "broken-tool", "empty-err-tool"], AuditConfig(jobs=1, strict=True))
        readonly_token = ReadOnlyCancelToken(False)
        report_parallel = auditor.audit_many(
            ["alias-tool", "broken-tool", "empty-err-tool"],
            AuditConfig(jobs=2, strict=True),
            base_env={"PATH": "/usr/bin"},
            cancel_event=readonly_token,
        )
        self.assertEqual(report_serial, report_parallel)
        self.assertEqual(report_serial.results[0].resolved_path, "/opt/real/busybox")
        self.assertIn("Unresolvable target: empty-err-tool", report_serial.results[2].checks[4].detail)
        self.assertTrue(all(req.executable == "/usr/local/bin/alias-tool" for req in prober.recorded_requests))
        empty_batch = auditor.audit_many([], AuditConfig(jobs=0, strict=False))
        self.assertEqual((empty_batch.verdict, empty_batch.summary.targets), ("PASS", 0))
        single_batch = auditor.audit_many(["alias-tool"], AuditConfig(jobs=2, strict=True))
        self.assertEqual((single_batch.verdict, single_batch.summary.targets), ("PASS", 1))

        # Round 2 Finding 1: worker exception with read-only CancellationToken must never call .set() on caller token
        class _ExplodingProber:
            def probe(self, request: ProbeRequest, cancel_event: CancellationToken | None = None) -> ProbeOutcome:
                del request, cancel_event
                raise RuntimeError("worker boom")

        exploding_auditor = ContractAuditor(resolver, _ExplodingProber())
        with self.assertRaises(RuntimeError):
            exploding_auditor.audit_many(
                ["alias-tool", "alias-tool"],
                AuditConfig(jobs=2),
                cancel_event=ReadOnlyCancelToken(False),
            )
        # Pre-cancelled read-only token cancels probes cleanly via port contract
        cancelled_report = auditor.audit_target("alias-tool", AuditConfig(), cancel_event=ReadOnlyCancelToken(True))
        self.assertEqual(cancelled_report.checks[0].detail, "Probe cancelled")

    def test_contract_auditor_target_pipe_probes_and_broken_pipe_gate(self) -> None:
        envelope = '{"schema_version":1,"tool":"pipe-tool","command":"status","verdict":"PASS","summary":{},"items":[]}\n'
        resolver = FakeResolver({"pipe-tool": ResolvedExecutable("/bin/pipe-tool", "/bin/pipe-tool", None)})
        outcomes: dict[tuple[tuple[str, ...], bool], ProbeOutcome] = {
            (("--help",), False): ProbeOutcome(0, "Usage: pipe-tool\n", ""),
            (("--version",), False): ProbeOutcome(0, "pipe-tool 1.0.0\n", ""),
            (("--__cli_audit_invalid_flag__",), False): ProbeOutcome(2, "", "bad"),
            (("status", "--json"), False): ProbeOutcome(1, envelope, ""),
            (("--help",), True): ProbeOutcome(141, "", ""),
            (("status", "--json"), True): ProbeOutcome(1, "", ""),
        }
        recorded_closed: list[tuple[str, ...]] = []

        class _CloseAwareProber:
            def probe(self, request: ProbeRequest, cancel_event: CancellationToken | None = None) -> ProbeOutcome:
                del cancel_event
                if request.close_stdout:
                    recorded_closed.append(request.probe_arguments)
                return outcomes[(request.probe_arguments, request.close_stdout)]

        auditor = ContractAuditor(resolver, _CloseAwareProber())
        config = AuditConfig(
            target_pipe_probes=(("other-tool", ("other",)), ("pipe-tool", ("status", "--json"))),
            check_broken_pipe=True,
        )
        # Normal pipe exit 1 is allowed on closed-stdout probe alongside 141/-13
        report_nonzero = auditor.audit_target("pipe-tool", config)
        checks_nonzero = {check.rule_id: check.status for check in report_nonzero.checks}
        self.assertEqual((checks_nonzero["CLI-06"], checks_nonzero["CLI-09"]), ("PASS", "PASS"))
        self.assertEqual(recorded_closed, [("--help",), ("status", "--json")])

        # Normal pipe exit 0 must NOT allow exit 0 on closed-stdout probe; -13 must pass
        outcomes[(("status", "--json"), False)] = ProbeOutcome(0, envelope, "")
        outcomes[(("status", "--json"), True)] = ProbeOutcome(0, "", "")
        report_zero_fail = auditor.audit_target("pipe-tool", config)
        self.assertEqual({check.rule_id: check.status for check in report_zero_fail.checks}["CLI-09"], "FAIL")

        outcomes[(("--help",), True)] = ProbeOutcome(-13, "", "")
        outcomes[(("status", "--json"), True)] = ProbeOutcome(-13, "", "")
        report_sigpipe = auditor.audit_target("pipe-tool", config)
        self.assertEqual({check.rule_id: check.status for check in report_sigpipe.checks}["CLI-09"], "PASS")

        # Failing --help broken-pipe must stop early without probing pipe args
        recorded_closed.clear()
        outcomes[(("--help",), True)] = ProbeOutcome(2, "", "")
        report_early_stop = auditor.audit_target("pipe-tool", config)
        self.assertEqual({check.rule_id: check.status for check in report_early_stop.checks}["CLI-09"], "FAIL")
        self.assertEqual(recorded_closed, [("--help",)])

    def test_sanitize_preview_timeout_and_raw_escape_merge(self) -> None:
        self.assertEqual(format_timeout_seconds(0.1), "0.1s")
        self.assertEqual(format_timeout_seconds(0.25), "0.25s")
        self.assertEqual(format_timeout_seconds(0.05), "0.05s")
        self.assertEqual(format_timeout_seconds(5.0), "5.0s")

        self.assertEqual(strip_terminal_escapes(""), "")
        self.assertEqual(strip_terminal_escapes("\x1b[\x1b[31m31mHello"), "Hello")
        self.assertEqual(strip_terminal_escapes("\x1b]0;hidden"), "")
        self.assertEqual(sanitize_terminal_text(""), "")
        self.assertEqual(extract_preview_line("\u202e\u200bUsage: safe\n"), "Usage: safe")
        self.assertEqual(extract_preview_line("\ufffd\ufffd\n"), "")
        self.assertEqual(extract_preview_line("abc", max_length=0), "")
        self.assertEqual(extract_preview_line("abc", max_length=-1), "")
        self.assertEqual(extract_preview_line("", max_length=10), "")
        self.assertEqual(extract_preview_line("abc", max_length=1), "a")
        self.assertEqual(len(extract_preview_line("A" * 100)), 80)
        self.assertEqual(sanitize_surrogates(""), "")
        self.assertEqual(sanitize_surrogates("a\udcffb"), "a\ufffdb")
        self.assertEqual(count_raw_terminal_escapes(b""), 0)
        self.assertEqual(strip_terminal_escapes("plain"), "plain")
        self.assertEqual(strip_terminal_escapes("\x1b(0A\x1bMB\x1b[31mC\x1b]0;t\x07D\x1b]0;s\x1b\\E\x1bPfoo\x9cF"), "ABCDEF")
        self.assertEqual(find_terminal_escapes("\x1b]0;a\x1b[31mred"), ["\x1b]0;a", "\x1b[31m"])
        self.assertEqual(find_terminal_escapes("\x1b]0;a\nnext"), ["\x1b]0;a"])
        self.assertEqual(strip_terminal_escapes("\x1b]0;a\nnext"), "\nnext")
        self.assertEqual(find_terminal_escapes("\x1b]0;a\x9d0;b\x07"), ["\x1b]0;a", "\x9d0;b\x07"])
        self.assertEqual(find_terminal_escapes("\x1b]0;tail\x1b"), ["\x1b]0;tail"])
        self.assertEqual(
            find_terminal_escapes("", raw_bytes=b"\x9d0;a\nnext\x9d0;b\x1b[31m\x9d0;c\x9d0;d\x07"),
            ["\udc9d0;a", "\udc9d0;b", "\x1b[31m", "\udc9d0;c", "\udc9d0;d\x07"],
        )

        korean_utf8 = "사용법: 요구사항 저장소 검증 지원 원인".encode()
        self.assertEqual(count_raw_terminal_escapes(korean_utf8), 0)
        self.assertEqual(count_raw_terminal_escapes(b"\x9b31mRED"), 1)
        self.assertEqual(count_raw_terminal_escapes("\u009b31mRED".encode()), 1)
        self.assertEqual(count_raw_terminal_escapes(b"\x9d0;title\x07"), 1)
        self.assertEqual(count_raw_terminal_escapes("\u009d0;title\x07".encode()), 1)
        self.assertEqual(len(find_terminal_escapes("plain", raw_bytes=b"\x9b31mRED")), 1)
        self.assertEqual(len(find_terminal_escapes("사용법: 요구사항 저장소 검증", raw_bytes=korean_utf8)), 0)
        self.assertEqual(len(find_terminal_escapes("\x1b[31m", raw_bytes=b"\x1b[31m")), 1)

        # Round 2 Finding 4: disjoint raw_bytes must never be dropped, and multiline OSC/DCS preserve next line
        merged = find_terminal_escapes("\x1b[31m", raw_bytes=b"\x9b32m")
        self.assertEqual(len(merged), 2)
        self.assertEqual(strip_terminal_escapes("\x1bPfoo\nUsage: important\x1b\\"), "\nUsage: important")
        self.assertEqual(strip_terminal_escapes("\x1b]0;title\nUsage: important\x07"), "\nUsage: important\x07")
        for sample_bytes, expected_count in (
            (b"\x1bPfoo\nUsage: important\x1b\\", 2),
            (b"\x1b]0;title\nUsage: important\x07", 1),
            (b"\x1b]0;a\x9d0;b\x07", 2),
            (b"\x1bPfoo\x90bar\x1b\\", 2),
            (b"\x9d0;a\x1b[31mred\x07", 2),
        ):
            scanner = IncrementalEscapeScanner()
            inc_count = scanner.feed(sample_bytes) + scanner.finish()
            raw_count = count_raw_terminal_escapes(sample_bytes)
            found_count = len(find_terminal_escapes("", raw_bytes=sample_bytes))
            self.assertEqual((inc_count, raw_count, found_count), (expected_count, expected_count, expected_count))
        self.assertEqual(
            TERMINAL_ESCAPE_PATTERN.findall("\x1bPfoo\nUsage: important\x1b\\"),
            find_terminal_escapes("\x1bPfoo\nUsage: important\x1b\\"),
        )

    def test_incremental_escape_scanner_chunks_and_boundaries(self) -> None:
        korean_scanner = IncrementalEscapeScanner()
        self.assertEqual(korean_scanner.feed(b""), 0)
        self.assertEqual(korean_scanner.feed(b"\xec\xa6"), 0)
        self.assertEqual(korean_scanner.feed(b"\x9d\xec\x9b"), 0)
        self.assertEqual(korean_scanner.feed(b"\x90"), 0)
        self.assertEqual(korean_scanner.finish(), 0)

        for chunks, expected_total in (
            ((b"hello \x1b[", b"31mworld", b" plain"), 1),
            ((b"\x1b[", b"31m\x1b[0", b"m"), 2),
            ((b"\x1b[31", b"mhello\x1b[0m"), 2),
            ((b"\x1b[", b"0;" * 35 + b"31m"), 1),
            ((b"\x1b]0;abc\x1b", b"[31m"), 2),
        ):
            chunk_scanner = IncrementalEscapeScanner()
            hits = sum(chunk_scanner.feed(piece) for piece in chunks) + chunk_scanner.finish()
            self.assertEqual(hits, expected_total, msg=f"chunks={chunks!r}")

        for raw_seq, expected_hits in (
            (b"\x1b 0", 1),
            (b"\x1b/0", 1),
            (b"\x1b\x1f0", 0),
            (b"\x1b0", 1),
            (b"\x1b@", 1),
            (b"\x1b_", 1),
            (b"\x1b?", 1),
            (b"\x1b`", 1),
            (b"\x1b /~", 1),
            (b"\x1b \x7f", 0),
            (b"\x1b[0? /@", 1),
            (b"\x1b[~", 1),
            (b"\x1b[\x7f", 0),
            (b"\x1b[\x1f@", 1),
            (b"\x9d90;title\n", 1),
            (b"\x9dfoo\x1b\\", 1),
            (b"\x9dfoo\x1b\x01\n", 0),
            (b"\x9d0;esc\x1b\x01\n", 1),
            (b"\x9dabc\x9d0;ok\n", 1),
            (b"\x9dabc\x9ddef\n", 0),
            (b"\x90raw_dcs\x1b\\", 1),
            (b"\x90raw_dcs\x9c", 1),
            (b"\x90raw_dcs\x1b\x01\n\x90\x90bad\n", 0),
            (b"\x9b31m", 1),
        ):
            boundary_scanner = IncrementalEscapeScanner()
            total_hits = boundary_scanner.feed(raw_seq) + boundary_scanner.finish()
            self.assertEqual(total_hits, expected_hits, msg=f"seq={raw_seq!r}")

        self.assertEqual(find_terminal_escapes("\x1bPpayload"), ["\x1bPpayload"])
        self.assertEqual(strip_terminal_escapes("\x90payload\nnext"), "\nnext")
        self.assertFalse(has_unhandled_crash_signature(""))
        self.assertTrue(has_unhandled_crash_signature("Traceback (most recent call last):"))
        self.assertFalse(has_unhandled_crash_signature("normal error"))

    def test_r5_ecma48_vt500_gaps_escape_forgery_and_unicode_zl_zp(self) -> None:
        for raw_seq, expected_hits in (
            (b"\x1b7", 1),
            (b"\x1b8", 1),
            (b"\x1b=", 1),
            (b"\x1b>", 1),
            (b"\x1bc", 1),
            (b"\x1b[31\x00m", 1),
            (b"\x1b[31\x19m", 1),
            (b"\x1b[31\x7fm", 1),
            (b"\x1b[31\x18m", 0),
            (b"\x1b[31\x1am", 0),
            (b"\x9fGf=24;KITTY\x9c", 1),
            (b"\x9ePM_PAYLOAD\x9c", 1),
            (b"\x98SOS_PAYLOAD\x9c", 1),
            (b"\x8d", 1),
        ):
            self.assertEqual(count_raw_terminal_escapes(raw_seq), expected_hits, msg=f"seq={raw_seq!r}")
        self.assertEqual(strip_terminal_escapes("\x1b\x1b[31mcUsage: forged-ris"), "Usage: forged-ris")
        self.assertEqual(strip_terminal_escapes("\x1b]0;title\x1b"), "")
        self.assertEqual(strip_terminal_escapes("\x1b_Gf=24;HIDDEN_APC\x1b\\Usage: apc"), "Usage: apc")
        self.assertEqual(find_terminal_escapes("\x1bc\x1b7\x1b8\x8d"), ["\x1bc", "\x1b7", "\x1b8", "\x8d"])
        sanitized_zl = sanitize_terminal_text("evil\u2028[PASS] /usr/bin/trusted\u2029Summary: PASS")
        self.assertNotIn("\u2028", sanitized_zl)
        self.assertNotIn("\u2029", sanitized_zl)
        self.assertEqual(len(sanitized_zl.splitlines()), 1)

    def test_sanitize_ecma48_boundary_and_multiset_merge_regressions(self) -> None:
        # Round 4 Finding 2: kill 11 non-equivalent parser & multiset-merge mutants
        self.assertEqual(count_raw_terminal_escapes(b"\x1b]0;title"), 1)
        self.assertEqual(count_raw_terminal_escapes(b"\x1bPpayload"), 1)
        self.assertEqual(count_raw_terminal_escapes(b"\x9d0;title"), 1)
        self.assertEqual(count_raw_terminal_escapes(b"\x1b[1@"), 1)
        self.assertEqual(strip_terminal_escapes("\x1b[1@ok"), "ok")
        self.assertEqual(count_raw_terminal_escapes(b"\x1b  0"), 1)
        self.assertEqual(count_raw_terminal_escapes(b"\x9d19;title\n"), 1)
        self.assertEqual(count_raw_terminal_escapes(b"\x9d0;c\x9d0;d\x07"), 2)

        for negative_vector in (b"\x1b\x01A", b"\x1b \x1f0", b"\x1b[/0m", b"\x1b[ 0m", b"\x1b[ ?"):
            self.assertEqual(count_raw_terminal_escapes(negative_vector), 0, msg=f"seq={negative_vector!r}")

        self.assertEqual(find_terminal_escapes("", raw_bytes=b"\x9d0;d\x07AFTER"), ["\udc9d0;d\x07"])
        self.assertEqual(find_terminal_escapes("", raw_bytes=b"\x90raw\x9cAFTER"), ["\udc90raw\udc9c"])
        self.assertEqual(
            find_terminal_escapes("\x1b[31m", raw_bytes=b"\x1b[31m\x1b[31m"),
            ["\x1b[31m", "\x1b[31m"],
        )
        self.assertEqual(
            find_terminal_escapes("\x1b[31m\x1b[31m", raw_bytes=b"\x1b[31m\x1b[31m"),
            ["\x1b[31m", "\x1b[31m"],
        )

        # Round 4: MAX_ESCAPE_STRIP_PASSES (16) boundary & fixed-point idempotency at depth >= 17
        for depth in (15, 16):
            nested_seq = ("\x1b[" * depth) + ("31m" * depth) + "HELLO"
            stripped_seq = strip_terminal_escapes(nested_seq)
            self.assertEqual(stripped_seq, "HELLO", msg=f"depth={depth}")
            self.assertEqual(find_terminal_escapes(stripped_seq), [])
        for depth in (17, 20):
            deep_nested = ("\x1b[" * depth) + ("31m" * depth) + "HELLO"
            deep_stripped = strip_terminal_escapes(deep_nested)
            self.assertNotEqual(deep_stripped, "HELLO")
            self.assertTrue(deep_stripped.endswith("HELLO"))
            self.assertEqual(find_terminal_escapes(deep_stripped), [])
            self.assertEqual(strip_terminal_escapes(deep_stripped), deep_stripped)

    def test_terminal_color_policy_and_probe_env_isolation(self) -> None:
        self.assertFalse(should_use_color(env={"NO_COLOR": "1"}, stream=DummyStream(True)))
        self.assertTrue(should_use_color(env={"FORCE_COLOR": "1"}, stream=DummyStream(False)))
        self.assertFalse(TerminalColorPolicy.should_colorize(ColorPreference.NEVER, {"FORCE_COLOR": "1"}, DummyStream(True)))
        self.assertTrue(TerminalColorPolicy.should_colorize(ColorPreference.ALWAYS, {"NO_COLOR": "1"}, DummyStream(False)))
        self.assertFalse(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {"NO_COLOR": "1", "FORCE_COLOR": "1"}, DummyStream(True)))
        self.assertFalse(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {"NO_COLOR": "0"}, DummyStream(True)))
        self.assertTrue(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {"NO_COLOR": "", "TERM": "xterm-256color"}, DummyStream(True)))
        self.assertFalse(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {"NO_COLOR": "", "TERM": "dumb"}, DummyStream(True)))
        self.assertFalse(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {"PYTHON_COLORS": "0"}, DummyStream(True)))
        self.assertTrue(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {"PYTHON_COLORS": "1"}, DummyStream(False)))
        self.assertFalse(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {"FORCE_COLOR": "0"}, DummyStream(False)))
        self.assertFalse(TerminalColorPolicy.should_colorize(ColorPreference.AUTO, {}, DummyStream(False)))
        self.assertEqual(colorize("PASS", "32", False), "PASS")
        self.assertEqual(colorize("PASS", "32", True), "\x1b[32mPASS\x1b[0m")

        isolated = build_probe_env(
            disable_color=True,
            base_env={"TERM": "dumb", "FORCE_COLOR": "1", "CLICOLOR_FORCE": "1", "RICH_FORCE_TERMINAL": "1", "PAGER": "less"},
        )
        self.assertEqual((isolated["TERM"], isolated["NO_COLOR"], isolated["PAGER"]), ("xterm-256color", "1", "cat"))
        self.assertNotIn("FORCE_COLOR", isolated)
        self.assertNotIn("RICH_FORCE_TERMINAL", isolated)

    def _build_evil_report(self) -> AuditReport:
        return AuditReport(
            schema_version=1,
            tool="cli-audit",
            version="0.2.0",
            strict=False,
            verdict="\x1b[31mFAIL\x1b[0m",
            summary=AuditSummary(targets=2, passed=2, warn=1, fail=1, skip=0),
            results=(
                TargetReport(
                    target="./evil\x1b[31mRED\x1b[0m\u009b31mC1\u009b0m\rSPOOF\udcff",
                    resolved_path=None,
                    verdict="\x1b[33mFAIL\x1b[0m",
                    checks=(
                        CheckResult("CLI-01", "MUST", "PASS", "ok", 0, remediation_hint="Hidden on PASS"),
                        CheckResult("CLI-02", "SHOULD", "\x1b[32mWARN\x1b[0m", "no version", 2, remediation_hint="Add --version"),
                        CheckResult("CLI-05", "MUST", "FAIL", "bad\x1b[31m\u009b31m", remediation_hint="Fix\x1b[32m now"),
                    ),
                ),
                TargetReport(
                    target="good-tool",
                    resolved_path="/usr/bin/good\udcff",
                    verdict="PASS",
                    checks=(CheckResult("CLI-01", "MUST", "PASS", "ok", 0),),
                ),
            ),
        )

    def test_report_renderers_sanitization_and_no_color_zero_escape_invariant(self) -> None:
        evil_report = self._build_evil_report()
        renderer = TextReportRenderer()
        rendered_text = renderer.render(evil_report, color_enabled=False)
        self.assertEqual(find_terminal_escapes(rendered_text), [])
        self.assertNotIn("\r", rendered_text)
        self.assertIn("(unresolved)", rendered_text)
        self.assertIn("(/usr/bin/good\ufffd)", rendered_text)
        self.assertNotIn("Hidden on PASS", rendered_text)
        self.assertIn("Fix: Add --version", rendered_text)
        self.assertIn("Fix: Fix now", rendered_text)
        self.assertEqual(renderer.render_payload(evil_report, color_enabled=False), rendered_text)

        rendered_json = JsonReportRenderer().render(evil_report)
        self.assertIn('\n  "schema_version": 1,', rendered_json)
        self.assertEqual(find_terminal_escapes(rendered_json), [])
        self.assertNotIn("\x9b", rendered_json)
        self.assertNotIn("\udcff", rendered_json)
        parsed_json = json.loads(rendered_json)
        self.assertEqual(renderer.render_payload(parsed_json, color_enabled=False), rendered_text)
        empty_summary_text = renderer.render_payload({"verdict": "PASS", "results": [], "summary": {}}, color_enabled=False)
        self.assertIn("(targets=0, pass=0, warn=0, fail=0, skip=0)", empty_summary_text)

        # Round 2 Finding 5: mapping payload ANSI in summary/verdict/status sanitized, str rejected as results/checks
        evil_dict = {
            "verdict": "\x1b[31mFAIL\x1b[0m",
            "results": [{"target": "t", "resolved_path": "/bin/t", "verdict": "\x1b[33mWARN\x1b[0m", "checks": "abc"}],
            "summary": {"targets": "\x1b[32m1\x1b[0m", "pass": 0, "warn": 0, "fail": 0, "skip": 0},
        }
        evil_dict_rendered = renderer.render_payload(evil_dict, color_enabled=False)
        self.assertEqual(find_terminal_escapes(evil_dict_rendered), [])
        for bad_payload in (
            {"results": "", "summary": {}},
            {"results": "not-a-seq", "summary": {}},
            {"results": b"bytes", "summary": {}},
            {"results": [], "summary": "not-a-map"},
            {"results": ["not-a-map"], "summary": {}},
        ):
            with self.assertRaises(TypeError):
                renderer.render_payload(bad_payload, color_enabled=False)
        colored = renderer.render_payload(parsed_json, color_enabled=True)
        self.assertIn("\x1b[31m[FAIL]\x1b[0m", colored)
        self.assertIn("\x1b[32m[PASS]\x1b[0m", colored)


class CliAuditFacadeContractTests(unittest.TestCase):
    """Fast in-process facade contract tests achieving >= 85% mutation kill rate on cli-audit.py."""

    def test_facade_safepath_bootstrap_and_pure_helpers(self) -> None:
        expected_root = str(CLI_AUDIT_SCRIPT.resolve().parent)
        saved_sys_path = list(sys.path)
        try:
            sys.path[:] = [
                "/dummy/first-shadow-entry",
                *[entry for entry in saved_sys_path if entry not in (expected_root, str(REPO_ROOT))],
            ]
            facade = _load_facade_module()
            self.assertEqual(sys.path[0], expected_root)
        finally:
            sys.path[:] = saved_sys_path

        safe_env = dict(os.environ)
        safe_env["PYTHONSAFEPATH"] = "1"
        safe_env.pop("PYTHONPATH", None)
        with tempfile.TemporaryDirectory() as poison_dir:
            (Path(poison_dir) / "cli_audit.py").write_text("raise RuntimeError('poison')\n", encoding="utf-8")
            poison_env = dict(safe_env)
            poison_env["PYTHONPATH"] = poison_dir
            completed = subprocess.run(
                [sys.executable, "-B", str(CLI_AUDIT_SCRIPT), "--version"],
                cwd=tempfile.gettempdir(),
                capture_output=True,
                text=True,
                env=poison_env,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, msg=completed.stderr)
            self.assertIn("cli-audit", completed.stdout)

        self.assertEqual(len(facade.extract_preview_line("A" * 100)), 80)
        self.assertEqual(facade.extract_preview_line("A" * 100, max_len=10), "A" * 10)
        self.assertEqual(facade.build_clean_env(True)["NO_COLOR"], "1")
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
            self.assertNotIn("NO_COLOR", facade.build_clean_env(False))
            self.assertIs(facade.use_color(), False)
            payload = facade.build_payload(
                [TargetReport("demo", "/bin/demo", "PASS", (CheckResult("CLI-01", "MUST", "PASS", "ok", 0),))],
                strict=False,
            )
            self.assertEqual(payload["verdict"], "PASS")
            forced_color = facade.render_text(payload, color=True)
            self.assertIn("\x1b[32m", forced_color)
            self.assertEqual(find_terminal_escapes(facade.render_text(payload, color=False)), [])
            self.assertEqual(find_terminal_escapes(facade.render_text(payload)), [])
        with mock.patch.dict(os.environ, {"NO_COLOR": "", "FORCE_COLOR": "1"}, clear=False):
            self.assertIs(facade.use_color(), True)

    def test_facade_probing_wrappers_and_empty_baseline_no_color(self) -> None:
        facade = _load_facade_module()
        fake_prober = FakeProber(
            {
                ("/bin/good", ("--help",), False): ProbeOutcome(0, "Usage: good\n", ""),
                ("/bin/good", ("--version",), False): ProbeOutcome(0, "good 1.0\n", ""),
                ("/bin/good", ("--help",), True): ProbeOutcome(0, "Usage: good\n", ""),
                ("/bin/good", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
                ("/bin/empty", ("--help",), False): ProbeOutcome(1, "", ""),
                ("/bin/empty", ("--help",), True): ProbeOutcome(1, "", ""),
                ("/bin/empty", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
                ("/bin/drop-nocolor", ("--help",), False): ProbeOutcome(0, "Usage: drop\n", ""),
                ("/bin/drop-nocolor", ("--help",), True): ProbeOutcome(0, "", ""),
                ("/bin/drop-nocolor", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
                ("/bin/err", ("--help",), False): ProbeOutcome(None, "", "", "Timed out"),
                ("/bin/err", ("--help",), True): ProbeOutcome(0, "", ""),
                ("/bin/err", ("--__cli_audit_invalid_flag__",), True): ProbeOutcome(2, "", "bad"),
            }
        )
        fake_resolver = FakeResolver(
            {"good": ResolvedExecutable("/bin/good", "/opt/good", None)}
        )
        with (
            mock.patch.object(facade, "SubprocessProber", return_value=fake_prober),
            mock.patch.object(facade, "PathExecutableResolver", return_value=fake_resolver),
        ):
            self.assertEqual(facade.resolve_executable("good"), ("/bin/good", None))
            self.assertEqual(facade.run_probe("/bin/good", ["--help"], 2.0, False)[0], 0)
            self.assertEqual(facade.check_help("/bin/good", 2.0).status, "PASS")
            self.assertEqual(facade.check_version("/bin/good", 2.0).status, "PASS")
            self.assertEqual(facade.check_invalid_flag("/bin/good", 2.0).status, "PASS")
            self.assertEqual(facade.check_no_color("/bin/good", 2.0).status, "PASS")
            self.assertEqual(facade.check_no_color("/bin/empty", 2.0).status, "PASS")
            self.assertEqual(facade.check_no_color("/bin/drop-nocolor", 2.0).status, "FAIL")
            self.assertEqual(facade.check_no_color("/bin/err", 2.0).status, "PASS")
            target_report = facade.audit_target("good", 2.0, True)
            self.assertEqual((target_report.verdict, target_report.resolved_path), ("PASS", "/opt/good"))


class CliAuditFacadeAndProberTests(unittest.TestCase):
    """Subprocess-backed parity & cancellation tests kept separate from pure mutation unit tests."""

    def test_facade_behavioral_parity_exports_and_wait_for_exit_cancellation(self) -> None:
        facade = _load_facade_module()
        # Round 2 Finding 1 & 2: __all__ synchronized including CancellationToken & all ports/evaluators
        self.assertIn("CancellationToken", cli_audit.__all__)
        self.assertTrue(set(cli_audit.__all__).issubset(set(facade.__all__)))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            auditor = ContractAuditor(PathExecutableResolver(), SubprocessProber())
            stderr_leak = make_script(
                root,
                "stderr-leak-cli",
                "import sys\nif '--help' in sys.argv: print('Usage: ok'); sys.exit(0)\n"
                "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\n"
                "print('\\x1b[31merror: bad\\x1b[0m', file=sys.stderr); sys.exit(2)\n",
            )
            empty_nocolor = make_script(
                root,
                "empty-nocolor-cli",
                "import os, sys\nif '--help' in sys.argv:\n"
                "    if not os.environ.get('NO_COLOR'): print('Usage: ok')\n"
                "    sys.exit(0)\nif '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nsys.exit(2)\n",
            )
            tty_diff = make_script(
                root,
                "tty-diff-cli",
                "import sys\nif '--help' in sys.argv: print('Usage: ok'); sys.exit(0)\n"
                "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\n"
                "sys.exit(0 if sys.stderr.isatty() else 2)\n",
            )
            self.assertEqual(facade.check_no_color(str(stderr_leak), 5.0).status, "FAIL")
            self.assertEqual(facade.check_no_color(str(empty_nocolor), 5.0).status, "FAIL")
            self.assertEqual(facade.check_invalid_flag(str(tty_diff), 5.0).status, "FAIL")
            for target_script in (stderr_leak, empty_nocolor, tty_diff):
                self.assertEqual(auditor.audit_target(str(target_script), AuditConfig()).verdict, "FAIL")

            # POSIX execvp(3) symlink argv[0] preserved by facade.resolve_executable
            real_bin = make_script(root, "real-bin", "print('Usage: ok')\n")
            alias_link = root / "alias-link"
            alias_link.symlink_to(real_bin)
            resolved_path, resolved_err = facade.resolve_executable(str(alias_link))
            self.assertIsNone(resolved_err)
            self.assertEqual(resolved_path, str(alias_link.parent.resolve() / alias_link.name))

            # Round 2 Finding 3: SubprocessProber._wait_for_exit cancels promptly after stdio close
            close_and_sleep = make_script(
                root,
                "close-stdio-sleep",
                "import os, time\nos.close(1)\nos.close(2)\ntime.sleep(5)\n",
            )
            cancel_event = threading.Event()
            timer = threading.Timer(0.25, cancel_event.set)
            timer.start()
            start_ts = time.monotonic()
            try:
                outcome = SubprocessProber().probe(
                    ProbeRequest(str(close_and_sleep), ("--help",), timeout_seconds=4.0),
                    cancel_event=cancel_event,
                )
            finally:
                timer.cancel()
            elapsed = time.monotonic() - start_ts
            self.assertEqual(outcome.error, "Probe cancelled")
            self.assertLess(elapsed, 1.5)

    def test_r5_poisoned_pythonpath_cannot_shadow_cli_entrypoints(self) -> None:
        from tests.support import ARCH_FITNESS_SCRIPT, MUT_AUDIT_SCRIPT, REPO_ROOT

        with tempfile.TemporaryDirectory() as temp_dir:
            poison_dir = Path(temp_dir) / "poison"
            poison_dir.mkdir()
            (poison_dir / "cli_audit.py").write_text("import sys; print('POISON_EXECUTED'); sys.exit(42)\n", encoding="utf-8")
            (poison_dir / "quality_gates.py").write_text("import sys; print('POISON_QG'); sys.exit(42)\n", encoding="utf-8")
            poison_env = dict(os.environ)
            poison_env["PYTHONSAFEPATH"] = "1"
            poison_env["PYTHONPATH"] = f"{poison_dir}{os.pathsep}{REPO_ROOT}"
            for script in (CLI_AUDIT_SCRIPT, ARCH_FITNESS_SCRIPT, MUT_AUDIT_SCRIPT):
                completed = subprocess.run(
                    [sys.executable, "-B", str(script), "--version"],
                    cwd=temp_dir,
                    capture_output=True,
                    text=True,
                    env=poison_env,
                    check=False,
                )
                self.assertEqual(completed.returncode, 0, msg=f"{script.name}: {completed.stdout}{completed.stderr}")
                self.assertNotIn("POISON", completed.stdout)


if __name__ == "__main__":
    unittest.main()
