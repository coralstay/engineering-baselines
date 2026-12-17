# ---
# title: test-cli-audit-properties
# description: cli-audit.py의 멱등성·결정성·순서 독립성·모노토니시티·임의 출력 무크래시를 검증하는 프로퍼티 기반 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-11'
# ---
# [왜] 개별 예제 테스트만으로는 임의 유니코드·제어문자·ANSI 이스케이프·종료 코드 조합, 다중 타깃 순열,
#   위반 항목 추가 시 판정 역전 여부를 전수 보장하기 어렵다. 프로퍼티 기반 테스트로 핵심 불변식을 기계적으로 검증한다.
# [동작] 입력: Hypothesis 전략(설치 시 `@given`) 또는 순수 stdlib 시드 고정 무작위 생성기(미설치 시 150회 이상) →
#   처리: `extract_preview_line`, `evaluate_*`, `compute_verdict`, `build_payload`, `render_text`, `resolve_executable`
#   순수 불변식과 모의 POSIX 셸 CLI 집합 대상 end-to-end `cli-audit.py` 2회 연속 실행·순열·모노토니시티 검증 →
#   출력: 전 불변식 통과 시 exit 0 (`.hypothesis` 캐시 파일 미생성: `database=None`)
# [확인] `python3 -m unittest discover -s tests -v`, `/usr/bin/python3 -m unittest discover -s tests -v`,
#   `PYTHONPATH=.../site-packages python3 -m pytest -p no:cacheprovider`, `ruff check`, `source-header lint --strict` 통과.
# [한계] end-to-end 서브프로세스 프로퍼티는 실행 시간 균형을 위해 8종 모의 POSIX 셸 CLI 카탈로그의 부분집합을 샘플링하며,
#   순수 파싱·집계 불변식은 Hypothesis/stdlib 생성기로 광범위한 임의 입력 공간을 탐색한다.

from __future__ import annotations

import importlib.util
import json
import os
import random
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any

try:
    from hypothesis import given, settings
    from hypothesis import strategies as hyp_strategies

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_AUDIT = REPO_ROOT / "cli-audit.py"
FALLBACK_ITERATIONS = 150
E2E_FALLBACK_ITERATIONS = 12
SEVERITY = {"PASS": 0, "WARN": 1, "FAIL": 2}
VALID_STATUSES = ("PASS", "WARN", "FAIL", "SKIP")
RULE_LEVELS = (
    ("CLI-01", "MUST"),
    ("CLI-02", "SHOULD"),
    ("CLI-03", "MUST"),
    ("CLI-04", "MUST"),
    ("CLI-05", "MUST"),
)


def load_cli_audit_module() -> ModuleType:
    module_name = "cli_audit_under_test"
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(module_name, CLI_AUDIT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


CLI_AUDIT_MODULE = load_cli_audit_module()

_EDGE_FRAGMENTS = (
    "",
    " ",
    "\t",
    "\n",
    "\r\n",
    "\x00",
    "\x07",
    "\x08",
    "\x1b",
    "\x1b[0m",
    "\x1b[31m",
    "\x1b[1;32m",
    "\x1b[38:2::255:0:0m",
    "\x1b[?25l",
    "\x1b]8;;https://example.test\x07link\x1b]8;;\x07",
    "\x1b]0;title\x1b\\",
    "\x1b[\x1b[31m31m",
    "\x7f",
    "\x85",
    "\u2028",
    "\u2029",
    "\ufffd",
    "Usage: tool [options]",
    "한글 도움말 🚀",
    "العربية",
    "日本語テスト",
    "Traceback (most recent call last):\nRuntimeError: boom",
)


def _rand_tricky_text(rng: random.Random, max_parts: int = 8) -> str:
    n_parts = rng.randint(0, max_parts)
    parts: list[str] = []
    for _ in range(n_parts):
        choice = rng.random()
        if choice < 0.55:
            parts.append(rng.choice(_EDGE_FRAGMENTS))
        elif choice < 0.8:
            length = rng.randint(1, 25)
            parts.append("".join(chr(rng.randint(32, 126)) for _ in range(length)))
        else:
            codepoints = [
                rng.choice(
                    [
                        rng.randint(0, 0x20),
                        rng.randint(0x7F, 0x9F),
                        rng.randint(0xAC00, 0xD7A3),
                        rng.randint(0x1F600, 0x1F64F),
                    ]
                )
                for _ in range(rng.randint(1, 10))
            ]
            parts.append("".join(chr(cp) for cp in codepoints))
    return "".join(parts)


def _random_exit_code(rng: random.Random) -> int | None:
    pool: list[int | None] = [None, -11, -9, -6, -2, -1, 0, 1, 2, 64, 65, 126, 127, 130, 255]
    if rng.random() < 0.7:
        return rng.choice(pool)
    return rng.randint(-64, 300)


def _random_check_result(rng: random.Random) -> Any:
    rule_id, level = rng.choice(RULE_LEVELS)
    status = rng.choice(VALID_STATUSES)
    return CLI_AUDIT_MODULE.CheckResult(
        rule_id=rule_id,
        level=level,
        status=status,
        detail=f"detail-{rng.randint(0, 99)}",
        returncode=_random_exit_code(rng),
    )


def _random_report(rng: random.Random, index: int, strict: bool) -> Any:
    checks = [_random_check_result(rng) for _ in range(rng.randint(1, 6))]
    verdict = CLI_AUDIT_MODULE.compute_verdict(checks, strict=strict)
    resolved_path = None if verdict == "FAIL" and rng.random() < 0.3 else f"/tmp/tool-{index}"
    return CLI_AUDIT_MODULE.TargetReport(
        target=f"tool-{index}",
        resolved_path=resolved_path,
        verdict=verdict,
        checks=checks,
    )


def _make_sh_script(directory: Path, rel_path: str, body: str, executable: bool = True) -> Path:
    path = directory / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
    mode = stat.S_IRUSR | stat.S_IWUSR
    if executable:
        mode |= stat.S_IXUSR
    os.chmod(path, mode)
    return path


def _run_cli_audit_json(targets: list[str], strict: bool) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    command = [sys.executable, str(CLI_AUDIT), "--json"]
    if strict:
        command.append("--strict")
    command.append("--")
    command.extend(targets)
    return subprocess.run(
        command,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )


if HAS_HYPOTHESIS:
    _TRICKY_TEXT_STRATEGY = hyp_strategies.one_of(
        hyp_strategies.text(max_size=240),
        hyp_strategies.lists(
            hyp_strategies.one_of(hyp_strategies.sampled_from(_EDGE_FRAGMENTS), hyp_strategies.text(max_size=40)),
            min_size=0,
            max_size=10,
        ).map("".join),
    )
    _EXIT_CODE_STRATEGY = hyp_strategies.one_of(
        hyp_strategies.none(),
        hyp_strategies.sampled_from([-11, -9, -6, -1, 0, 1, 2, 64, 65, 127, 130, 255]),
        hyp_strategies.integers(min_value=-128, max_value=512),
    )
    _ERROR_STRATEGY = hyp_strategies.one_of(hyp_strategies.none(), hyp_strategies.text(min_size=1, max_size=80))
    _CHECK_RESULT_STRATEGY = hyp_strategies.builds(
        CLI_AUDIT_MODULE.CheckResult,
        rule_id=hyp_strategies.sampled_from([rule_id for rule_id, _ in RULE_LEVELS]),
        level=hyp_strategies.sampled_from(["MUST", "SHOULD"]),
        status=hyp_strategies.sampled_from(VALID_STATUSES),
        detail=hyp_strategies.text(
            alphabet=hyp_strategies.characters(blacklist_categories=("Cc", "Cs")),
            min_size=1,
            max_size=40,
        ),
        returncode=_EXIT_CODE_STRATEGY,
    )


class CliAuditPropertyTests(unittest.TestCase):
    _e2e_tmpdir: tempfile.TemporaryDirectory[str]
    _catalog: dict[str, str]

    @classmethod
    def _build_pass_catalog(cls, root: Path) -> dict[str, str]:
        return {
            "pass_plain": str(
                _make_sh_script(
                    root,
                    "pass-plain",
                    (
                        'case "$1" in\n'
                        "  --help) printf 'Usage: pass-plain [options]\\n'; exit 0;;\n"
                        "  --version) printf 'pass-plain 1.0.0\\n'; exit 0;;\n"
                        "  *) printf 'unknown option\\n' >&2; exit 2;;\n"
                        "esac\n"
                    ),
                )
            ),
            "pass_ansi_aware": str(
                _make_sh_script(
                    root,
                    "pass-ansi-aware",
                    (
                        'case "$1" in\n'
                        "  --help)\n"
                        '    if [ -n "$NO_COLOR" ]; then\n'
                        "      printf 'Usage: pass-ansi-aware\\n'\n"
                        "    else\n"
                        "      printf '\\033[32mUsage: pass-ansi-aware\\033[0m\\n'\n"
                        "    fi\n"
                        "    exit 0;;\n"
                        "  --version) printf 'pass-ansi-aware 2.1.0\\n'; exit 0;;\n"
                        "  *) printf 'unknown\\n' >&2; exit 64;;\n"
                        "esac\n"
                    ),
                )
            ),
            "pass_unicode": str(
                _make_sh_script(
                    root,
                    "한글 폴더/도구 cli",
                    (
                        'case "$1" in\n'
                        "  --help) printf '사용법: 도구 cli [옵션]\\n'; exit 0;;\n"
                        "  --version) printf '도구 0.9.0\\n'; exit 0;;\n"
                        "  *) printf '오류: 알 수 없는 옵션\\n' >&2; exit 2;;\n"
                        "esac\n"
                    ),
                )
            ),
        }

    @classmethod
    def _build_nonpass_catalog(cls, root: Path) -> dict[str, str]:
        return {
            "warn_no_version": str(
                _make_sh_script(
                    root,
                    "warn-no-version",
                    (
                        'case "$1" in\n'
                        "  --help) printf 'Usage: warn-no-version\\n'; exit 0;;\n"
                        "  *) printf 'unsupported\\n' >&2; exit 2;;\n"
                        "esac\n"
                    ),
                )
            ),
            "fail_ansi_leak": str(
                _make_sh_script(
                    root,
                    "fail-ansi-leak",
                    (
                        'case "$1" in\n'
                        "  --help) printf '\\033[38:2::255:0:0mUsage: fail-ansi-leak\\033[0m\\n'; exit 0;;\n"
                        "  --version) printf '1.0.0\\n'; exit 0;;\n"
                        "  *) exit 2;;\n"
                        "esac\n"
                    ),
                )
            ),
            "fail_traceback": str(
                _make_sh_script(
                    root,
                    "fail-traceback",
                    (
                        'case "$1" in\n'
                        "  --help) printf 'Usage: fail-traceback\\n'; exit 0;;\n"
                        "  --version) printf '1.0.0\\n'; exit 0;;\n"
                        "  *) printf 'Traceback (most recent call last):\\nValueError: bad\\n' >&2; exit 1;;\n"
                        "esac\n"
                    ),
                )
            ),
            "fail_broken_help": str(_make_sh_script(root, "fail-broken-help", "exit 1\n")),
            "fail_unresolved": str(root / "missing-executable"),
        }

    @classmethod
    def setUpClass(cls) -> None:
        cls._e2e_tmpdir = tempfile.TemporaryDirectory()
        root = Path(cls._e2e_tmpdir.name)
        cls._catalog = {**cls._build_pass_catalog(root), **cls._build_nonpass_catalog(root)}

    @classmethod
    def tearDownClass(cls) -> None:
        cls._e2e_tmpdir.cleanup()

    def _assert_preview_invariants(self, text: str, max_length: int) -> None:
        preview = CLI_AUDIT_MODULE.extract_preview_line(text, max_len=max_length)
        self.assertIsInstance(preview, str)
        self.assertLessEqual(len(preview), max(0, max_length))
        self.assertIsNone(CLI_AUDIT_MODULE.ANSI_ESCAPE_RE.search(preview))
        self.assertIsNone(CLI_AUDIT_MODULE.OSC_ESCAPE_RE.search(preview))
        self.assertNotIn("\n", preview)
        self.assertNotIn("\r", preview)
        self.assertFalse(any(ord(character) < 32 or 127 <= ord(character) <= 159 for character in preview))
        # Idempotency: f(f(x)) == f(x)
        self.assertEqual(CLI_AUDIT_MODULE.extract_preview_line(preview, max_len=max_length), preview)

    def _assert_check_serializable(self, expected_rule: str, check_result: Any) -> None:
        self.assertEqual(check_result.rule_id, expected_rule)
        self.assertIn(check_result.status, VALID_STATUSES)
        self.assertTrue(check_result.detail)
        json.dumps(
            {
                "rule_id": check_result.rule_id,
                "level": check_result.level,
                "status": check_result.status,
                "detail": check_result.detail,
                "returncode": check_result.returncode,
            },
            ensure_ascii=False,
        )

    def _assert_no_color_and_sanitized_details(
        self,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        outcomes: tuple[Any, Any, Any],
    ) -> None:
        help_first, version_first, color_first = outcomes
        is_signal_empty = (
            exit_code is not None
            and (exit_code < 0 or exit_code > 128)
            and not stdout.strip()
            and not stderr.strip()
        )
        has_escape = bool(
            CLI_AUDIT_MODULE.ANSI_ESCAPE_RE.search(stdout)
            or CLI_AUDIT_MODULE.ANSI_ESCAPE_RE.search(stderr)
        )
        self.assertEqual(color_first.status, "FAIL" if (has_escape or is_signal_empty) else "PASS")
        for check_result in (help_first, version_first):
            self.assertIsNone(CLI_AUDIT_MODULE.ANSI_ESCAPE_RE.search(check_result.detail))
            self.assertIsNone(CLI_AUDIT_MODULE.OSC_ESCAPE_RE.search(check_result.detail))
            self.assertNotIn("\x00", check_result.detail)

    def _assert_error_free_evaluator_contracts(
        self,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        outcomes: tuple[Any, Any, Any, Any],
    ) -> None:
        help_first, version_first, color_first, invalid_flag_first = outcomes
        has_tb = CLI_AUDIT_MODULE.TRACEBACK_MARKER in stdout or CLI_AUDIT_MODULE.TRACEBACK_MARKER in stderr
        if has_tb:
            self.assertEqual(help_first.status, "FAIL")
            self.assertEqual(version_first.status, "FAIL")
            self.assertEqual(invalid_flag_first.status, "FAIL")
        if exit_code is None or exit_code <= 0 or exit_code in (126, 127) or exit_code > 128:
            self.assertEqual(invalid_flag_first.status, "FAIL")
        if exit_code == 0 and not has_tb:
            self.assertNotIn("signal", invalid_flag_first.detail)
            self.assertIn("exited with 0", invalid_flag_first.detail)
        self._assert_no_color_and_sanitized_details(exit_code, stdout, stderr, (help_first, version_first, color_first))

    def _assert_evaluator_invariants(
        self,
        exit_code: int | None,
        stdout: str,
        stderr: str,
        error: str | None,
    ) -> None:
        help_first = CLI_AUDIT_MODULE.evaluate_help(exit_code, stdout, stderr, error)
        version_first = CLI_AUDIT_MODULE.evaluate_version(exit_code, stdout, stderr, error)
        color_first = CLI_AUDIT_MODULE.evaluate_no_color(exit_code, stdout, stderr, error)
        invalid_flag_first = CLI_AUDIT_MODULE.evaluate_invalid_flag(exit_code, stdout, stderr, error)

        self.assertEqual(help_first, CLI_AUDIT_MODULE.evaluate_help(exit_code, stdout, stderr, error))
        self.assertEqual(version_first, CLI_AUDIT_MODULE.evaluate_version(exit_code, stdout, stderr, error))
        self.assertEqual(color_first, CLI_AUDIT_MODULE.evaluate_no_color(exit_code, stdout, stderr, error))
        self.assertEqual(invalid_flag_first, CLI_AUDIT_MODULE.evaluate_invalid_flag(exit_code, stdout, stderr, error))

        for expected_rule, check_result in (
            ("CLI-01", help_first),
            ("CLI-02", version_first),
            ("CLI-03", color_first),
            ("CLI-04", invalid_flag_first),
        ):
            self._assert_check_serializable(expected_rule, check_result)

        if error is None:
            self._assert_error_free_evaluator_contracts(
                exit_code,
                stdout,
                stderr,
                (help_first, version_first, color_first, invalid_flag_first),
            )

    def _assert_verdict_invariants(self, checks: list[Any], permuted_checks: list[Any], strict: bool) -> None:
        verdict_first = CLI_AUDIT_MODULE.compute_verdict(checks, strict=strict)
        verdict_second = CLI_AUDIT_MODULE.compute_verdict(checks, strict=strict)
        permuted_verdict = CLI_AUDIT_MODULE.compute_verdict(permuted_checks, strict=strict)
        self.assertEqual(verdict_first, verdict_second)
        self.assertEqual(verdict_first, permuted_verdict)

        relaxed_verdict = CLI_AUDIT_MODULE.compute_verdict(checks, strict=False)
        strict_verdict = CLI_AUDIT_MODULE.compute_verdict(checks, strict=True)
        self.assertGreaterEqual(SEVERITY[strict_verdict], SEVERITY[relaxed_verdict])

        forced_fail_check = CLI_AUDIT_MODULE.CheckResult("CLI-01", "MUST", "FAIL", "forced fail", 1)
        forced_warn_check = CLI_AUDIT_MODULE.CheckResult("CLI-02", "SHOULD", "WARN", "forced warn", 1)
        forced_pass_check = CLI_AUDIT_MODULE.CheckResult("CLI-05", "MUST", "PASS", "ok", 0)

        self.assertEqual(CLI_AUDIT_MODULE.compute_verdict([*checks, forced_fail_check], strict=strict), "FAIL")
        with_warn = CLI_AUDIT_MODULE.compute_verdict([*checks, forced_warn_check], strict=strict)
        self.assertGreaterEqual(SEVERITY[with_warn], SEVERITY[verdict_first])
        self.assertGreaterEqual(SEVERITY[with_warn], SEVERITY["FAIL" if strict else "WARN"])
        with_pass = CLI_AUDIT_MODULE.compute_verdict([*checks, forced_pass_check], strict=strict)
        self.assertEqual(with_pass, verdict_first)

    def _assert_payload_invariants(self, reports: list[Any], permuted_reports: list[Any], strict: bool) -> None:
        payload_first = CLI_AUDIT_MODULE.build_payload(reports, strict=strict)
        payload_second = CLI_AUDIT_MODULE.build_payload(reports, strict=strict)
        permuted_payload = CLI_AUDIT_MODULE.build_payload(permuted_reports, strict=strict)

        self.assertEqual(payload_first, payload_second)
        self.assertEqual(payload_first["verdict"], permuted_payload["verdict"])
        self.assertEqual(payload_first["summary"], permuted_payload["summary"])

        summary = payload_first["summary"]
        assert isinstance(summary, dict)
        self.assertEqual(summary["targets"], len(reports))
        total_checks = sum(len(report.checks) for report in reports)
        self.assertEqual(
            summary["pass"] + summary["warn"] + summary["fail"] + summary["skip"],
            total_checks,
        )

        # Strict monotonicity
        relaxed_payload = CLI_AUDIT_MODULE.build_payload(reports, strict=False)
        strict_payload = CLI_AUDIT_MODULE.build_payload(reports, strict=True)
        self.assertGreaterEqual(SEVERITY[str(strict_payload["verdict"])], SEVERITY[str(relaxed_payload["verdict"])])

        # Monotonicity on adding FAIL / WARN target reports
        fail_report = CLI_AUDIT_MODULE.TargetReport(
            target="forced-fail",
            resolved_path=None,
            verdict="FAIL",
            checks=[CLI_AUDIT_MODULE.CheckResult("CLI-05", "MUST", "FAIL", "missing")],
        )
        warn_report = CLI_AUDIT_MODULE.TargetReport(
            target="forced-warn",
            resolved_path="/tmp/warn",
            verdict="WARN",
            checks=[CLI_AUDIT_MODULE.CheckResult("CLI-02", "SHOULD", "WARN", "no version")],
        )
        self.assertEqual(CLI_AUDIT_MODULE.build_payload([*reports, fail_report], strict=strict)["verdict"], "FAIL")
        after_warn = str(CLI_AUDIT_MODULE.build_payload([*reports, warn_report], strict=strict)["verdict"])
        self.assertGreaterEqual(SEVERITY[after_warn], SEVERITY[str(payload_first["verdict"])])
        if strict:
            self.assertEqual(after_warn, "FAIL")

        # JSON determinism & plain-text render crash-freedom
        dumped = json.dumps(payload_first, ensure_ascii=False, indent=2)
        self.assertEqual(json.loads(dumped), payload_first)
        rendered_first = CLI_AUDIT_MODULE.render_text(payload_first, color=False)
        rendered_second = CLI_AUDIT_MODULE.render_text(payload_first, color=False)
        self.assertEqual(rendered_first, rendered_second)
        self.assertNotIn("\x1b[", rendered_first)

    def _assert_resolve_invariants(self, raw_target: str) -> None:
        first_resolution = CLI_AUDIT_MODULE.resolve_executable(raw_target)
        second_resolution = CLI_AUDIT_MODULE.resolve_executable(raw_target)
        self.assertEqual(first_resolution, second_resolution)
        resolved_path, resolution_error = first_resolution
        if resolved_path is None:
            self.assertIsInstance(resolution_error, str)
            self.assertTrue(resolution_error)
        else:
            self.assertIsNone(resolution_error)
            self.assertTrue(resolved_path)

    def _assert_e2e_subset_invariants(self, keys: list[str], strict: bool) -> None:
        targets = [self._catalog[key] for key in keys]
        run_first = _run_cli_audit_json(targets, strict=strict)
        run_second = _run_cli_audit_json(targets, strict=strict)
        self.assertEqual(run_first.returncode, run_second.returncode)
        self.assertEqual(run_first.stdout, run_second.stdout)
        self.assertEqual(run_first.stderr, run_second.stderr)

        payload_first = json.loads(run_first.stdout)
        payload_second = json.loads(run_second.stdout)
        self.assertEqual(payload_first, payload_second)
        self.assertEqual(run_first.returncode, 1 if payload_first["verdict"] == "FAIL" else 0)

        # Order independence (reversed order)
        reversed_targets = list(reversed(targets))
        reversed_run = _run_cli_audit_json(reversed_targets, strict=strict)
        reversed_payload = json.loads(reversed_run.stdout)
        self.assertEqual(reversed_run.returncode, run_first.returncode)
        self.assertEqual(reversed_payload["verdict"], payload_first["verdict"])
        self.assertEqual(reversed_payload["summary"], payload_first["summary"])
        results_by_target_first = {item["target"]: item for item in payload_first["results"]}
        results_by_target_reversed = {item["target"]: item for item in reversed_payload["results"]}
        self.assertEqual(results_by_target_first, results_by_target_reversed)

        # Monotonicity: appending a failing CLI never reverts to PASS/WARN
        with_fail = _run_cli_audit_json([*targets, self._catalog["fail_ansi_leak"]], strict=strict)
        payload_fail = json.loads(with_fail.stdout)
        self.assertEqual(with_fail.returncode, 1)
        self.assertEqual(payload_fail["verdict"], "FAIL")

    if HAS_HYPOTHESIS:

        @settings(database=None, max_examples=150, deadline=None)
        @given(text=_TRICKY_TEXT_STRATEGY, max_length=hyp_strategies.integers(min_value=0, max_value=120))
        def test_extract_preview_line_invariants(self, text: str, max_length: int) -> None:
            self._assert_preview_invariants(text, max_length)

        @settings(database=None, max_examples=150, deadline=None)
        @given(
            exit_code=_EXIT_CODE_STRATEGY,
            stdout=_TRICKY_TEXT_STRATEGY,
            stderr=_TRICKY_TEXT_STRATEGY,
            error=_ERROR_STRATEGY,
        )
        def test_probe_evaluators_crash_free_idempotent_and_contracts(
            self,
            exit_code: int | None,
            stdout: str,
            stderr: str,
            error: str | None,
        ) -> None:
            self._assert_evaluator_invariants(exit_code, stdout, stderr, error)

        @settings(database=None, max_examples=150, deadline=None)
        @given(checks=hyp_strategies.lists(_CHECK_RESULT_STRATEGY, min_size=0, max_size=12), strict=hyp_strategies.booleans(), data=hyp_strategies.data())
        def test_compute_verdict_permutation_and_monotonicity(
            self,
            checks: list[Any],
            strict: bool,
            data: Any,
        ) -> None:
            permuted_checks = data.draw(hyp_strategies.permutations(checks))
            self._assert_verdict_invariants(checks, permuted_checks, strict)

        @settings(database=None, max_examples=120, deadline=None)
        @given(
            check_groups=hyp_strategies.lists(hyp_strategies.lists(_CHECK_RESULT_STRATEGY, min_size=1, max_size=6), min_size=0, max_size=8),
            strict=hyp_strategies.booleans(),
            data=hyp_strategies.data(),
        )
        def test_build_payload_permutation_monotonicity_and_render_invariants(
            self,
            check_groups: list[list[Any]],
            strict: bool,
            data: Any,
        ) -> None:
            reports = [
                CLI_AUDIT_MODULE.TargetReport(
                    target=f"target-{index}",
                    resolved_path=f"/bin/target-{index}",
                    verdict=CLI_AUDIT_MODULE.compute_verdict(group, strict=strict),
                    checks=group,
                )
                for index, group in enumerate(check_groups)
            ]
            permuted_reports = data.draw(hyp_strategies.permutations(reports))
            self._assert_payload_invariants(reports, permuted_reports, strict)

        @settings(database=None, max_examples=150, deadline=None)
        @given(
            raw_target=hyp_strategies.one_of(
                _TRICKY_TEXT_STRATEGY,
                hyp_strategies.sampled_from(["", "\x00", "/bin/ls\x00", "~", "/" + "a" * 5000, "./missing/한글 공백"]),
            )
        )
        def test_resolve_executable_arbitrary_inputs_never_crash(self, raw_target: str) -> None:
            self._assert_resolve_invariants(raw_target)

        @settings(database=None, max_examples=15, deadline=None)
        @given(
            keys=hyp_strategies.lists(
                hyp_strategies.sampled_from(
                    [
                        "pass_plain",
                        "pass_ansi_aware",
                        "pass_unicode",
                        "warn_no_version",
                        "fail_ansi_leak",
                        "fail_traceback",
                        "fail_broken_help",
                        "fail_unresolved",
                    ]
                ),
                min_size=1,
                max_size=4,
                unique=True,
            ),
            strict=hyp_strategies.booleans(),
        )
        def test_end_to_end_cli_idempotency_order_independence_and_monotonicity(
            self,
            keys: list[str],
            strict: bool,
        ) -> None:
            self._assert_e2e_subset_invariants(keys, strict)

    else:

        def test_extract_preview_line_invariants(self) -> None:
            rng = random.Random(20261211)
            for _ in range(FALLBACK_ITERATIONS):
                self._assert_preview_invariants(_rand_tricky_text(rng), rng.randint(0, 120))

        def test_probe_evaluators_crash_free_idempotent_and_contracts(self) -> None:
            rng = random.Random(20261212)
            for _ in range(FALLBACK_ITERATIONS):
                error_text = None if rng.random() < 0.8 else f"err-{rng.randint(0, 99)}"
                self._assert_evaluator_invariants(
                    _random_exit_code(rng),
                    _rand_tricky_text(rng),
                    _rand_tricky_text(rng),
                    error_text,
                )

        def test_compute_verdict_permutation_and_monotonicity(self) -> None:
            rng = random.Random(20261213)
            for _ in range(FALLBACK_ITERATIONS):
                checks = [_random_check_result(rng) for _ in range(rng.randint(0, 12))]
                permuted_checks = list(checks)
                rng.shuffle(permuted_checks)
                self._assert_verdict_invariants(checks, permuted_checks, rng.choice([False, True]))

        def test_build_payload_permutation_monotonicity_and_render_invariants(self) -> None:
            rng = random.Random(20261214)
            for _ in range(FALLBACK_ITERATIONS):
                strict = rng.choice([False, True])
                reports = [_random_report(rng, index, strict) for index in range(rng.randint(0, 8))]
                permuted_reports = list(reports)
                rng.shuffle(permuted_reports)
                self._assert_payload_invariants(reports, permuted_reports, strict)

        def test_resolve_executable_arbitrary_inputs_never_crash(self) -> None:
            rng = random.Random(20261215)
            fixed = ["", "\x00", "/bin/ls\x00", "~", "/" + "a" * 5000, "./missing/한글 공백"]
            for sample in fixed:
                self._assert_resolve_invariants(sample)
            for _ in range(FALLBACK_ITERATIONS):
                self._assert_resolve_invariants(_rand_tricky_text(rng, max_parts=5))

        def test_end_to_end_cli_idempotency_order_independence_and_monotonicity(self) -> None:
            rng = random.Random(20261216)
            all_keys = sorted(self._catalog)
            for _ in range(E2E_FALLBACK_ITERATIONS):
                keys = rng.sample(all_keys, k=rng.randint(1, 4))
                self._assert_e2e_subset_invariants(keys, rng.choice([False, True]))


if __name__ == "__main__":
    unittest.main()
