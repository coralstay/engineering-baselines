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
    from hypothesis import strategies as st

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


CLI_MOD = load_cli_audit_module()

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


def _rand_rc(rng: random.Random) -> int | None:
    pool: list[int | None] = [None, -11, -9, -6, -2, -1, 0, 1, 2, 64, 65, 126, 127, 130, 255]
    if rng.random() < 0.7:
        return rng.choice(pool)
    return rng.randint(-64, 300)


def _rand_check(rng: random.Random) -> Any:
    rule_id, level = rng.choice(RULE_LEVELS)
    status = rng.choice(VALID_STATUSES)
    return CLI_MOD.CheckResult(
        rule_id=rule_id,
        level=level,
        status=status,
        detail=f"detail-{rng.randint(0, 99)}",
        returncode=_rand_rc(rng),
    )


def _rand_report(rng: random.Random, idx: int, strict: bool) -> Any:
    checks = [_rand_check(rng) for _ in range(rng.randint(1, 6))]
    verdict = CLI_MOD.compute_verdict(checks, strict=strict)
    resolved = None if verdict == "FAIL" and rng.random() < 0.3 else f"/tmp/tool-{idx}"
    return CLI_MOD.TargetReport(
        target=f"tool-{idx}",
        resolved_path=resolved,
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
    cmd = [sys.executable, str(CLI_AUDIT), "--json"]
    if strict:
        cmd.append("--strict")
    cmd.append("--")
    cmd.extend(targets)
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )


if HAS_HYPOTHESIS:
    _TRICKY_TEXT_ST = st.one_of(
        st.text(max_size=240),
        st.lists(
            st.one_of(st.sampled_from(_EDGE_FRAGMENTS), st.text(max_size=40)),
            min_size=0,
            max_size=10,
        ).map("".join),
    )
    _RC_ST = st.one_of(
        st.none(),
        st.sampled_from([-11, -9, -6, -1, 0, 1, 2, 64, 65, 127, 130, 255]),
        st.integers(min_value=-128, max_value=512),
    )
    _ERROR_ST = st.one_of(st.none(), st.text(min_size=1, max_size=80))
    _CHECK_ST = st.builds(
        CLI_MOD.CheckResult,
        rule_id=st.sampled_from([r for r, _ in RULE_LEVELS]),
        level=st.sampled_from(["MUST", "SHOULD"]),
        status=st.sampled_from(VALID_STATUSES),
        detail=st.text(
            alphabet=st.characters(blacklist_categories=("Cc", "Cs")),
            min_size=1,
            max_size=40,
        ),
        returncode=_RC_ST,
    )


class CliAuditPropertyTests(unittest.TestCase):
    _e2e_tmpdir: tempfile.TemporaryDirectory[str]
    _catalog: dict[str, str]

    @classmethod
    def setUpClass(cls) -> None:
        cls._e2e_tmpdir = tempfile.TemporaryDirectory()
        root = Path(cls._e2e_tmpdir.name)
        cls._catalog = {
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
            "fail_broken_help": str(
                _make_sh_script(
                    root,
                    "fail-broken-help",
                    "exit 1\n",
                )
            ),
            "fail_unresolved": str(root / "missing-executable"),
        }

    @classmethod
    def tearDownClass(cls) -> None:
        cls._e2e_tmpdir.cleanup()

    def _assert_preview_invariants(self, text: str, max_len: int) -> None:
        out = CLI_MOD.extract_preview_line(text, max_len=max_len)
        self.assertIsInstance(out, str)
        self.assertLessEqual(len(out), max(0, max_len))
        self.assertIsNone(CLI_MOD.ANSI_ESCAPE_RE.search(out))
        self.assertIsNone(CLI_MOD.OSC_ESCAPE_RE.search(out))
        self.assertNotIn("\n", out)
        self.assertNotIn("\r", out)
        self.assertFalse(any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in out))
        # Idempotency: f(f(x)) == f(x)
        self.assertEqual(CLI_MOD.extract_preview_line(out, max_len=max_len), out)

    def _assert_evaluator_invariants(
        self,
        rc: int | None,
        stdout: str,
        stderr: str,
        error: str | None,
    ) -> None:
        h1 = CLI_MOD.evaluate_help(rc, stdout, stderr, error)
        h2 = CLI_MOD.evaluate_help(rc, stdout, stderr, error)
        v1 = CLI_MOD.evaluate_version(rc, stdout, stderr, error)
        v2 = CLI_MOD.evaluate_version(rc, stdout, stderr, error)
        c1 = CLI_MOD.evaluate_no_color(rc, stdout, stderr, error)
        c2 = CLI_MOD.evaluate_no_color(rc, stdout, stderr, error)
        i1 = CLI_MOD.evaluate_invalid_flag(rc, stdout, stderr, error)
        i2 = CLI_MOD.evaluate_invalid_flag(rc, stdout, stderr, error)

        self.assertEqual(h1, h2)
        self.assertEqual(v1, v2)
        self.assertEqual(c1, c2)
        self.assertEqual(i1, i2)

        for expected_rule, res in (("CLI-01", h1), ("CLI-02", v1), ("CLI-03", c1), ("CLI-04", i1)):
            self.assertEqual(res.rule_id, expected_rule)
            self.assertIn(res.status, VALID_STATUSES)
            self.assertTrue(res.detail)
            json.dumps(
                {
                    "rule_id": res.rule_id,
                    "level": res.level,
                    "status": res.status,
                    "detail": res.detail,
                    "returncode": res.returncode,
                },
                ensure_ascii=False,
            )

        if error is None:
            has_tb = CLI_MOD.TRACEBACK_MARKER in stdout or CLI_MOD.TRACEBACK_MARKER in stderr
            if has_tb:
                self.assertEqual(h1.status, "FAIL")
                self.assertEqual(v1.status, "WARN")
                self.assertEqual(i1.status, "FAIL")
            if rc is None or rc <= 0:
                self.assertEqual(i1.status, "FAIL")
            if CLI_MOD.ANSI_ESCAPE_RE.search(stdout) or CLI_MOD.ANSI_ESCAPE_RE.search(stderr):
                self.assertEqual(c1.status, "FAIL")
            else:
                self.assertEqual(c1.status, "PASS")
            for res in (h1, v1):
                self.assertIsNone(CLI_MOD.ANSI_ESCAPE_RE.search(res.detail))
                self.assertIsNone(CLI_MOD.OSC_ESCAPE_RE.search(res.detail))
                self.assertNotIn("\x00", res.detail)

    def _assert_verdict_invariants(self, checks: list[Any], perm: list[Any], strict: bool) -> None:
        v1 = CLI_MOD.compute_verdict(checks, strict=strict)
        v2 = CLI_MOD.compute_verdict(checks, strict=strict)
        v_perm = CLI_MOD.compute_verdict(perm, strict=strict)
        self.assertEqual(v1, v2)
        self.assertEqual(v1, v_perm)

        v_relaxed = CLI_MOD.compute_verdict(checks, strict=False)
        v_strict = CLI_MOD.compute_verdict(checks, strict=True)
        self.assertGreaterEqual(SEVERITY[v_strict], SEVERITY[v_relaxed])

        fail_chk = CLI_MOD.CheckResult("CLI-01", "MUST", "FAIL", "forced fail", 1)
        warn_chk = CLI_MOD.CheckResult("CLI-02", "SHOULD", "WARN", "forced warn", 1)
        pass_chk = CLI_MOD.CheckResult("CLI-05", "MUST", "PASS", "ok", 0)

        self.assertEqual(CLI_MOD.compute_verdict([*checks, fail_chk], strict=strict), "FAIL")
        with_warn = CLI_MOD.compute_verdict([*checks, warn_chk], strict=strict)
        self.assertGreaterEqual(SEVERITY[with_warn], SEVERITY[v1])
        self.assertGreaterEqual(SEVERITY[with_warn], SEVERITY["FAIL" if strict else "WARN"])
        with_pass = CLI_MOD.compute_verdict([*checks, pass_chk], strict=strict)
        self.assertEqual(with_pass, v1)

    def _assert_payload_invariants(self, reports: list[Any], perm: list[Any], strict: bool) -> None:
        p1 = CLI_MOD.build_payload(reports, strict=strict)
        p2 = CLI_MOD.build_payload(reports, strict=strict)
        p_perm = CLI_MOD.build_payload(perm, strict=strict)

        self.assertEqual(p1, p2)
        self.assertEqual(p1["verdict"], p_perm["verdict"])
        self.assertEqual(p1["summary"], p_perm["summary"])

        summary = p1["summary"]
        assert isinstance(summary, dict)
        self.assertEqual(summary["targets"], len(reports))
        total_checks = sum(len(r.checks) for r in reports)
        self.assertEqual(
            summary["pass"] + summary["warn"] + summary["fail"] + summary["skip"],
            total_checks,
        )

        # Strict monotonicity
        p_relaxed = CLI_MOD.build_payload(reports, strict=False)
        p_strict = CLI_MOD.build_payload(reports, strict=True)
        self.assertGreaterEqual(SEVERITY[str(p_strict["verdict"])], SEVERITY[str(p_relaxed["verdict"])])

        # Monotonicity on adding FAIL / WARN target reports
        fail_report = CLI_MOD.TargetReport(
            target="forced-fail",
            resolved_path=None,
            verdict="FAIL",
            checks=[CLI_MOD.CheckResult("CLI-05", "MUST", "FAIL", "missing")],
        )
        warn_report = CLI_MOD.TargetReport(
            target="forced-warn",
            resolved_path="/tmp/warn",
            verdict="WARN",
            checks=[CLI_MOD.CheckResult("CLI-02", "SHOULD", "WARN", "no version")],
        )
        self.assertEqual(CLI_MOD.build_payload([*reports, fail_report], strict=strict)["verdict"], "FAIL")
        after_warn = str(CLI_MOD.build_payload([*reports, warn_report], strict=strict)["verdict"])
        self.assertGreaterEqual(SEVERITY[after_warn], SEVERITY[str(p1["verdict"])])
        if strict:
            self.assertEqual(after_warn, "FAIL")

        # JSON determinism & plain-text render crash-freedom
        dumped = json.dumps(p1, ensure_ascii=False, indent=2)
        self.assertEqual(json.loads(dumped), p1)
        rendered_1 = CLI_MOD.render_text(p1, color=False)
        rendered_2 = CLI_MOD.render_text(p1, color=False)
        self.assertEqual(rendered_1, rendered_2)
        self.assertNotIn("\x1b[", rendered_1)

    def _assert_resolve_invariants(self, raw_target: str) -> None:
        r1 = CLI_MOD.resolve_executable(raw_target)
        r2 = CLI_MOD.resolve_executable(raw_target)
        self.assertEqual(r1, r2)
        resolved, err = r1
        if resolved is None:
            self.assertIsInstance(err, str)
            self.assertTrue(err)
        else:
            self.assertIsNone(err)
            self.assertTrue(resolved)

    def _assert_e2e_subset_invariants(self, keys: list[str], strict: bool) -> None:
        targets = [self._catalog[k] for k in keys]
        run1 = _run_cli_audit_json(targets, strict=strict)
        run2 = _run_cli_audit_json(targets, strict=strict)
        self.assertEqual(run1.returncode, run2.returncode)
        self.assertEqual(run1.stdout, run2.stdout)
        self.assertEqual(run1.stderr, run2.stderr)

        payload1 = json.loads(run1.stdout)
        payload2 = json.loads(run2.stdout)
        self.assertEqual(payload1, payload2)
        self.assertEqual(run1.returncode, 1 if payload1["verdict"] == "FAIL" else 0)

        # Order independence (reversed order)
        rev_targets = list(reversed(targets))
        run_rev = _run_cli_audit_json(rev_targets, strict=strict)
        payload_rev = json.loads(run_rev.stdout)
        self.assertEqual(run_rev.returncode, run1.returncode)
        self.assertEqual(payload_rev["verdict"], payload1["verdict"])
        self.assertEqual(payload_rev["summary"], payload1["summary"])
        by_target_1 = {item["target"]: item for item in payload1["results"]}
        by_target_rev = {item["target"]: item for item in payload_rev["results"]}
        self.assertEqual(by_target_1, by_target_rev)

        # Monotonicity: appending a failing CLI never reverts to PASS/WARN
        with_fail = _run_cli_audit_json([*targets, self._catalog["fail_ansi_leak"]], strict=strict)
        payload_fail = json.loads(with_fail.stdout)
        self.assertEqual(with_fail.returncode, 1)
        self.assertEqual(payload_fail["verdict"], "FAIL")

    if HAS_HYPOTHESIS:

        @settings(database=None, max_examples=150, deadline=None)
        @given(text=_TRICKY_TEXT_ST, max_len=st.integers(min_value=0, max_value=120))
        def test_extract_preview_line_invariants(self, text: str, max_len: int) -> None:
            self._assert_preview_invariants(text, max_len)

        @settings(database=None, max_examples=150, deadline=None)
        @given(rc=_RC_ST, stdout=_TRICKY_TEXT_ST, stderr=_TRICKY_TEXT_ST, error=_ERROR_ST)
        def test_probe_evaluators_crash_free_idempotent_and_contracts(
            self,
            rc: int | None,
            stdout: str,
            stderr: str,
            error: str | None,
        ) -> None:
            self._assert_evaluator_invariants(rc, stdout, stderr, error)

        @settings(database=None, max_examples=150, deadline=None)
        @given(checks=st.lists(_CHECK_ST, min_size=0, max_size=12), strict=st.booleans(), data=st.data())
        def test_compute_verdict_permutation_and_monotonicity(
            self,
            checks: list[Any],
            strict: bool,
            data: Any,
        ) -> None:
            perm = data.draw(st.permutations(checks))
            self._assert_verdict_invariants(checks, perm, strict)

        @settings(database=None, max_examples=120, deadline=None)
        @given(
            check_groups=st.lists(st.lists(_CHECK_ST, min_size=1, max_size=6), min_size=0, max_size=8),
            strict=st.booleans(),
            data=st.data(),
        )
        def test_build_payload_permutation_monotonicity_and_render_invariants(
            self,
            check_groups: list[list[Any]],
            strict: bool,
            data: Any,
        ) -> None:
            reports = [
                CLI_MOD.TargetReport(
                    target=f"target-{idx}",
                    resolved_path=f"/bin/target-{idx}",
                    verdict=CLI_MOD.compute_verdict(group, strict=strict),
                    checks=group,
                )
                for idx, group in enumerate(check_groups)
            ]
            perm = data.draw(st.permutations(reports))
            self._assert_payload_invariants(reports, perm, strict)

        @settings(database=None, max_examples=150, deadline=None)
        @given(
            raw_target=st.one_of(
                _TRICKY_TEXT_ST,
                st.sampled_from(["", "\x00", "/bin/ls\x00", "~", "/" + "a" * 5000, "./missing/한글 공백"]),
            )
        )
        def test_resolve_executable_arbitrary_inputs_never_crash(self, raw_target: str) -> None:
            self._assert_resolve_invariants(raw_target)

        @settings(database=None, max_examples=15, deadline=None)
        @given(
            keys=st.lists(
                st.sampled_from(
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
            strict=st.booleans(),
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
                err = None if rng.random() < 0.8 else f"err-{rng.randint(0, 99)}"
                self._assert_evaluator_invariants(
                    _rand_rc(rng),
                    _rand_tricky_text(rng),
                    _rand_tricky_text(rng),
                    err,
                )

        def test_compute_verdict_permutation_and_monotonicity(self) -> None:
            rng = random.Random(20261213)
            for _ in range(FALLBACK_ITERATIONS):
                checks = [_rand_check(rng) for _ in range(rng.randint(0, 12))]
                perm = list(checks)
                rng.shuffle(perm)
                self._assert_verdict_invariants(checks, perm, rng.choice([False, True]))

        def test_build_payload_permutation_monotonicity_and_render_invariants(self) -> None:
            rng = random.Random(20261214)
            for _ in range(FALLBACK_ITERATIONS):
                strict = rng.choice([False, True])
                reports = [_rand_report(rng, idx, strict) for idx in range(rng.randint(0, 8))]
                perm = list(reports)
                rng.shuffle(perm)
                self._assert_payload_invariants(reports, perm, strict)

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
