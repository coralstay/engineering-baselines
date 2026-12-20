# ---
# title: test-cli-audit
# description: cli-audit.py의 CLI-01~CLI-05 블랙박스 계약 규칙·JSON 출력·strict 모드·자기 감사를 검증하는 테스트 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-20'
# ---
# [왜] cli-audit.py가 정상 CLI·규칙 위반 CLI(ANSI 누출·미처리 Traceback·--help 실패·--version 누락·미존재 명령·
#   시그널 크래시·비정상 UTF-8·타임아웃 고아 프로세스·NaN/Inf 인자·유니코드/공백/상대경로)를 정확히 판정하고
#   동일 입력 2회 연속 실행 멱등성과 스스로의 CLI 계약도 준수함을 회귀 없이 보장하기 위해 단위·통합 테스트가 필요하다.
# [동작] 입력: 임시 디렉토리에 생성한 모의 실행 스크립트(정상·위반·경계 케이스별)와 실제 cli-audit.py 경로 →
#   처리: unittest로 모듈 함수·audit_target()·subprocess 실행 결과를 규칙 ID·종료 코드·JSON 스키마·2회 멱등성별로 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -m unittest discover -s tests -v`, `/usr/bin/python3 -m unittest discover -s tests -v`,
#   `pytest -p no:cacheprovider`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX 환경(macOS/Linux)의 실행 권한(chmod +x)과 프로세스 그룹(setsid/killpg)을 전제로 하며 Windows .exe/.bat은 다루지 않는다.

from __future__ import annotations

import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_AUDIT = REPO_ROOT / "cli-audit.py"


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


def make_executable_script(directory: Path, name: str, body: str, executable: bool = True) -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    mode = stat.S_IRUSR | stat.S_IWUSR
    if executable:
        mode |= stat.S_IXUSR
    os.chmod(path, mode)
    return path


def run_cli_audit(
    *args: str,
    env_override: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [sys.executable, str(CLI_AUDIT), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        check=False,
    )


class CliAuditTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_self_audit_passes_strict_json(self) -> None:
        completed = run_cli_audit(str(CLI_AUDIT), "--strict", "--json")
        self.assertEqual(completed.returncode, 0, msg=completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["tool"], "cli-audit")
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(payload["summary"]["pass"], 5)
        self.assertEqual(payload["summary"]["fail"], 0)
        self.assertEqual(payload["summary"]["warn"], 0)

    def test_compliant_mock_cli_passes(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "good-cli",
            (
                "import os, sys\n"
                "if '--help' in sys.argv:\n"
                "    prefix = '' if os.environ.get('NO_COLOR') else '\\x1b[32m'\n"
                "    suffix = '' if os.environ.get('NO_COLOR') else '\\x1b[0m'\n"
                "    print(f'{prefix}Usage: good-cli [options]{suffix}')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('good-cli 1.2.3')\n"
                "    sys.exit(0)\n"
                "print('error: unknown option', file=sys.stderr)\n"
                "sys.exit(2)\n"
            ),
        )
        completed = run_cli_audit(str(script), "--strict", "--json")
        self.assertEqual(completed.returncode, 0, msg=completed.stdout)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(
            statuses,
            {"CLI-01": "PASS", "CLI-02": "PASS", "CLI-03": "PASS", "CLI-04": "PASS", "CLI-05": "PASS"},
        )

    def test_missing_version_warns_and_fails_only_under_strict(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "no-version-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: no-version-cli')\n"
                "    sys.exit(0)\n"
                "print('unknown option', file=sys.stderr)\n"
                "sys.exit(2)\n"
            ),
        )
        normal = run_cli_audit(str(script), "--json")
        self.assertEqual(normal.returncode, 0, msg=normal.stdout)
        payload = json.loads(normal.stdout)
        self.assertEqual(payload["verdict"], "WARN")
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-02"], "WARN")

        strict = run_cli_audit(str(script), "--strict", "--json")
        self.assertEqual(strict.returncode, 1, msg=strict.stdout)
        strict_payload = json.loads(strict.stdout)
        self.assertEqual(strict_payload["verdict"], "FAIL")

    def test_ansi_leak_under_no_color_fails_cli_03(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "ansi-leak-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('\\x1b[31mUsage: ansi-leak-cli\\x1b[0m')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('0.1.0')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        completed = run_cli_audit(str(script), "--json")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-03"], "FAIL")

    def test_traceback_on_invalid_flag_fails_cli_04(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "crash-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: crash-cli')\n"
                "    sys.exit(0)\n"
                "raise RuntimeError('boom')\n"
            ),
        )
        completed = run_cli_audit(str(script), "--json")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-04"], "FAIL")

    def test_unknown_flag_exiting_zero_fails_cli_04(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "accept-all-cli",
            (
                "import sys\n"
                "print('Usage: accept-all-cli')\n"
                "sys.exit(0)\n"
            ),
        )
        completed = run_cli_audit(str(script), "--json")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-04"], "FAIL")

    def test_non_executable_and_missing_target_fail_cli_05(self) -> None:
        non_exec = make_executable_script(
            self.tmpdir,
            "not-exec-cli",
            "print('hi')\n",
            executable=False,
        )
        completed = run_cli_audit(str(non_exec), "definitely_missing_binary_xyz_999", "--json")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["summary"]["targets"], 2)
        for item in payload["results"]:
            self.assertEqual(item["verdict"], "FAIL")
            statuses = {c["rule_id"]: c["status"] for c in item["checks"]}
            self.assertEqual(statuses["CLI-05"], "FAIL")
            self.assertEqual(statuses["CLI-01"], "SKIP")

    def test_broken_help_fails_cli_01(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "broken-help-cli",
            (
                "import sys\n"
                "sys.exit(1)\n"
            ),
        )
        completed = run_cli_audit(str(script), "--json")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-01"], "FAIL")
        self.assertEqual(statuses["CLI-03"], "PASS")

    def test_timeout_protection_catches_hanging_cli(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "hang-cli",
            (
                "import time\n"
                "time.sleep(5)\n"
            ),
        )
        completed = run_cli_audit(str(script), "--timeout", "0.2", "--json")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-01"], "FAIL")
        self.assertEqual(statuses["CLI-04"], "FAIL")

    def test_invalid_cli_audit_arguments_exit_2(self) -> None:
        bad_timeout = run_cli_audit(str(CLI_AUDIT), "--timeout", "0")
        self.assertEqual(bad_timeout.returncode, 2)
        unknown = run_cli_audit("--no-such-flag-for-audit")
        self.assertEqual(unknown.returncode, 2)
        self.assertNotIn("Traceback", unknown.stderr)

    def test_text_output_respects_no_color(self) -> None:
        completed = run_cli_audit(str(CLI_AUDIT), env_override={"NO_COLOR": "1", "FORCE_COLOR": "1"})
        self.assertEqual(completed.returncode, 0, msg=completed.stdout)
        self.assertNotIn("\x1b[", completed.stdout)
        self.assertIn("Summary: PASS", completed.stdout)

    def test_idempotency_consecutive_runs_text_and_json(self) -> None:
        good = make_executable_script(
            self.tmpdir,
            "idempotent-good",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: idempotent-good [options]')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('idempotent-good 1.0.0')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        warn_only = make_executable_script(
            self.tmpdir,
            "idempotent-warn",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: idempotent-warn')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        missing = str(self.tmpdir / "does-not-exist")
        before_files = sorted(p.name for p in self.tmpdir.iterdir())

        for extra_flags in ([], ["--json"], ["--strict", "--json"]):
            run1 = run_cli_audit(str(good), str(warn_only), missing, *extra_flags)
            run2 = run_cli_audit(str(good), str(warn_only), missing, *extra_flags)
            self.assertEqual(run1.returncode, run2.returncode)
            self.assertEqual(run1.stdout, run2.stdout)
            self.assertEqual(run1.stderr, run2.stderr)
            if "--json" in extra_flags:
                self.assertEqual(json.loads(run1.stdout), json.loads(run2.stdout))

        after_files = sorted(p.name for p in self.tmpdir.iterdir())
        self.assertEqual(before_files, after_files)

    def test_non_finite_and_negative_timeouts_exit_2_without_traceback(self) -> None:
        for bad_value in ("0", "-1", "-0.5", "nan", "inf", "-inf"):
            completed = run_cli_audit(str(CLI_AUDIT), "--timeout", bad_value)
            self.assertEqual(completed.returncode, 2, msg=f"timeout={bad_value}: {completed.stderr}")
            self.assertNotIn("Traceback", completed.stderr, msg=f"timeout={bad_value}: {completed.stderr}")

    def test_no_color_blocks_ansi_leak_from_audited_cli_help_and_version(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "ansi-when-allowed",
            (
                "import os, sys\n"
                "if '--help' in sys.argv:\n"
                "    if os.environ.get('NO_COLOR'):\n"
                "        print('Usage: ansi-when-allowed')\n"
                "    else:\n"
                "        print('\\x1b[32m\\x1b]8;;https://example.test\\x07Usage: ansi-when-allowed\\x1b]8;;\\x07\\x1b[0m')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('\\x1b[36mansi-when-allowed 2.0.0\\x1b[0m')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        text_run = run_cli_audit(str(script), env_override={"NO_COLOR": "1"})
        self.assertEqual(text_run.returncode, 0, msg=text_run.stdout + text_run.stderr)
        self.assertNotIn("\x1b[", text_run.stdout)
        self.assertNotIn("\x1b]", text_run.stdout)
        self.assertIn("Usage: ansi-when-allowed", text_run.stdout)

        json_run = run_cli_audit(str(script), "--strict", "--json")
        self.assertEqual(json_run.returncode, 0, msg=json_run.stdout)
        payload = json.loads(json_run.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        for check in payload["results"][0]["checks"]:
            self.assertNotIn("\x1b[", check["detail"])
            self.assertNotIn("\x1b]", check["detail"])

    def test_no_color_overrides_python_colors_on_self_help(self) -> None:
        completed = run_cli_audit("--help", env_override={"NO_COLOR": "1", "PYTHON_COLORS": "1", "FORCE_COLOR": "1"})
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        self.assertNotIn("\x1b[", completed.stdout)
        self.assertIn("usage: cli-audit", completed.stdout)

    def test_colon_sgr_ansi_leak_fails_cli_03_and_python_colors_env_isolated(self) -> None:
        colon_leak = make_executable_script(
            self.tmpdir,
            "colon-sgr-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('\\x1b[38:2::255:0:0mUsage: colon-sgr-cli\\x1b[0m')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('1.0.0')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        leak_run = run_cli_audit(str(colon_leak), "--json")
        self.assertEqual(leak_run.returncode, 1)
        leak_payload = json.loads(leak_run.stdout)
        leak_statuses_by_rule = {check["rule_id"]: check["status"] for check in leak_payload["results"][0]["checks"]}
        self.assertEqual(leak_statuses_by_rule["CLI-03"], "FAIL")

        clean_run = run_cli_audit(
            str(CLI_AUDIT),
            "--strict",
            "--json",
            env_override={"PYTHON_COLORS": "1", "PY_COLORS": "1", "FORCE_COLOR": "1", "CLICOLOR_FORCE": "1"},
        )
        self.assertEqual(clean_run.returncode, 0, msg=clean_run.stdout + clean_run.stderr)
        clean_payload = json.loads(clean_run.stdout)
        self.assertEqual(clean_payload["verdict"], "PASS")

    def test_ansi_only_or_control_only_help_fails_cli_01(self) -> None:
        ansi_only = make_executable_script(
            self.tmpdir,
            "ansi-only-help",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('\\x1b[32m\\x1b[0m')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        control_only_help_script = make_executable_script(
            self.tmpdir,
            "ctrl-only-help",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    sys.stdout.buffer.write(b'\\x00\\x07\\x08\\r\\n')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        completed = run_cli_audit(str(ansi_only), str(control_only_help_script), "--json")
        self.assertEqual(completed.returncode, 1)
        payload = json.loads(completed.stdout)
        for result in payload["results"]:
            statuses_by_rule_id = {check["rule_id"]: check["status"] for check in result["checks"]}
            self.assertEqual(statuses_by_rule_id["CLI-01"], "FAIL", msg=result)

    def test_invalid_utf8_and_binary_control_bytes_no_crash(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "binary-output-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    sys.stdout.buffer.write(b'\\xff\\xfeUsage: bin\\x00cli\\x07\\r\\n')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    sys.stdout.buffer.write(b'\\x80\\x81 1.0.0\\x00\\n')\n"
                "    sys.exit(0)\n"
                "sys.stderr.buffer.write(b'\\xffinvalid flag\\n')\n"
                "sys.exit(2)\n"
            ),
        )
        completed = run_cli_audit(str(script), "--strict", "--json")
        self.assertEqual(completed.returncode, 0, msg=completed.stdout + completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        for check in payload["results"][0]["checks"]:
            self.assertNotIn("\x00", check["detail"])
            self.assertNotIn("\x07", check["detail"])
            self.assertNotIn("\r", check["detail"])

    def test_version_empty_exit_zero_warns_and_traceback_fails_cli_02(self) -> None:
        empty_version_script = make_executable_script(
            self.tmpdir,
            "empty-version-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: empty-version-cli')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        traceback_version_script = make_executable_script(
            self.tmpdir,
            "tb-version-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: tb-version-cli')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('Traceback (most recent call last):\\nRuntimeError: bad', file=sys.stderr)\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        completed = run_cli_audit(str(empty_version_script), str(traceback_version_script), "--json")
        self.assertEqual(completed.returncode, 1, msg=completed.stdout)
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["verdict"], "FAIL")
        empty_cli02 = next(check for check in payload["results"][0]["checks"] if check["rule_id"] == "CLI-02")
        self.assertEqual(empty_cli02["status"], "WARN", msg=payload["results"][0])
        tb_cli02 = next(check for check in payload["results"][1]["checks"] if check["rule_id"] == "CLI-02")
        self.assertEqual(tb_cli02["status"], "FAIL", msg=payload["results"][1])
        self.assertEqual(tb_cli02["level"], "MUST", msg=payload["results"][1])

    def test_signal_crash_on_invalid_flag_fails_cli_04(self) -> None:
        # Use non-core-dumping SIGTERM so live subprocess signal capture is verified without triggering macOS ReportCrash dialogs; SIGABRT (-6 / 134) is covered in test_cli_audit_core.py.
        script = make_executable_script(
            self.tmpdir,
            "signal-crash-cli",
            (
                "import os, signal, sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: signal-crash-cli')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('1.0.0')\n"
                "    sys.exit(0)\n"
                "os.kill(os.getpid(), signal.SIGTERM)\n"
            ),
        )
        completed = run_cli_audit(str(script), "--json")
        self.assertEqual(completed.returncode, 1, msg=completed.stdout)
        payload = json.loads(completed.stdout)
        cli04 = next(c for c in payload["results"][0]["checks"] if c["rule_id"] == "CLI-04")
        self.assertEqual(cli04["status"], "FAIL")
        self.assertLess(cli04["returncode"], 0)
        self.assertEqual(cli04["returncode"], -int(signal.SIGTERM))
        self.assertIn(f"signal {int(signal.SIGTERM)}", cli04["detail"])

    def test_unicode_spaces_relative_and_dash_prefixed_paths(self) -> None:
        unicode_script = make_executable_script(
            self.tmpdir,
            "한글 폴더/my tool 🚀",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('사용법: my tool 🚀 [옵션]')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('my-tool 1.0.0')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        dash_script = make_executable_script(
            self.tmpdir,
            "-dash-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: -dash-cli')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv:\n"
                "    print('1.0.0')\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        relative_run = run_cli_audit(
            "--strict",
            "--json",
            "--",
            "./한글 폴더/my tool 🚀",
            "./한글 폴더/../한글 폴더/my tool 🚀",
            str(unicode_script),
            "./-dash-cli",
            cwd=self.tmpdir,
        )
        self.assertEqual(relative_run.returncode, 0, msg=relative_run.stdout + relative_run.stderr)
        payload = json.loads(relative_run.stdout)
        self.assertEqual(payload["verdict"], "PASS")
        resolved_unicode = {r["resolved_path"] for r in payload["results"][:3]}
        self.assertEqual(resolved_unicode, {str(unicode_script.resolve())})
        self.assertEqual(payload["results"][3]["resolved_path"], str(dash_script.resolve()))

    def test_filesystem_edge_cases_fail_cli_05_without_traceback(self) -> None:
        cli_audit_module = load_cli_audit_module()
        broken = self.tmpdir / "broken-link"
        broken.symlink_to(self.tmpdir / "missing-target")

        loop_a = self.tmpdir / "loop-a"
        loop_b = self.tmpdir / "loop-b"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)

        subdir = self.tmpdir / "a-directory"
        subdir.mkdir()

        locked_dir = self.tmpdir / "locked-dir"
        locked_dir.mkdir()
        locked_child = make_executable_script(locked_dir, "inner", "print('hi')\n")
        os.chmod(locked_dir, 0)
        try:
            for weird in (
                "",
                "foo\x00bar",
                "/bin/ls\x00",
                "/" + "a" * 5000,
                str(broken),
                str(loop_a),
                str(subdir),
                str(locked_child),
            ):
                resolved_path, resolution_error = cli_audit_module.resolve_executable(weird)
                self.assertIsNone(resolved_path, msg=f"expected failure for {weird[:40]!r}")
                self.assertTrue(resolution_error, msg=f"expected error message for {weird[:40]!r}")

            completed = run_cli_audit(str(broken), str(loop_a), str(subdir), "/" + "a" * 5000, "", "--json")
            self.assertEqual(completed.returncode, 1)
            self.assertNotIn("Traceback", completed.stderr)
            payload = json.loads(completed.stdout)
            self.assertEqual(payload["summary"]["targets"], 5)
            for item in payload["results"]:
                self.assertEqual(item["verdict"], "FAIL")
                cli05 = next(check for check in item["checks"] if check["rule_id"] == "CLI-05")
                self.assertEqual(cli05["status"], "FAIL")
        finally:
            os.chmod(locked_dir, stat.S_IRWXU)

    def test_timeout_cleans_up_grandchild_process_group(self) -> None:
        cli_audit_module = load_cli_audit_module()
        pidfile = self.tmpdir / "grandchild.pid"
        wrapper = self.tmpdir / "grandchild-hang.sh"
        wrapper.write_text(
            f"#!/bin/sh\n/bin/sleep 5 &\nprintf '%s\\n' \"$!\" > '{pidfile}'\nwait\n",
            encoding="utf-8",
        )
        os.chmod(wrapper, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)

        start_monotonic = time.monotonic()
        exit_code, _, _, error_message = cli_audit_module.run_probe(
            str(wrapper), ["--help"], timeout=0.6, no_color=True
        )
        elapsed_seconds = time.monotonic() - start_monotonic
        self.assertIsNone(exit_code)
        self.assertIsNotNone(error_message)
        self.assertIn("Timed out", error_message or "")
        self.assertLess(elapsed_seconds, 3.0)

        self.assertTrue(pidfile.exists(), msg="Grandchild pidfile was never written before timeout")
        time.sleep(0.05)
        grandchild_pid = int(pidfile.read_text(encoding="utf-8").strip())
        with self.assertRaises(ProcessLookupError):
            os.kill(grandchild_pid, 0)

    def test_korean_utf8_continuation_bytes_pass_cli_03_while_real_c1_fails(self) -> None:
        korean_help = "사용법: 요구사항 저장소 검증 지원 원인"
        korean_bytes = korean_help.encode("utf-8")
        self.assertIn(0x9B, korean_bytes)
        self.assertIn(0x9D, korean_bytes)

        korean_cli = make_executable_script(
            self.tmpdir,
            "korean-utf8-cli",
            (
                "import sys\n"
                f"if '--help' in sys.argv: print({korean_help!r}); sys.exit(0)\n"
                "if '--version' in sys.argv: print('korean-utf8-cli 1.0.0'); sys.exit(0)\n"
                "print('오류: 알 수 없는 옵션', file=sys.stderr)\n"
                "sys.exit(2)\n"
            ),
        )
        raw_c1_cli = make_executable_script(
            self.tmpdir,
            "raw-c1-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    sys.stdout.buffer.write(b'\\x9b31mUsage: raw-c1\\x9b0m\\n')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )
        utf8_c1_cli = make_executable_script(
            self.tmpdir,
            "utf8-c1-cli",
            (
                "import sys\n"
                "if '--help' in sys.argv:\n"
                "    print('\\u009b31mUsage: utf8-c1\\u009b0m')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\n"
                "sys.exit(2)\n"
            ),
        )

        korean_run = run_cli_audit(str(korean_cli), "--strict", "--json")
        self.assertEqual(korean_run.returncode, 0, msg=korean_run.stdout + korean_run.stderr)
        korean_payload = json.loads(korean_run.stdout)
        self.assertEqual(korean_payload["verdict"], "PASS")
        korean_statuses = {check["rule_id"]: check["status"] for check in korean_payload["results"][0]["checks"]}
        self.assertEqual(korean_statuses["CLI-03"], "PASS")

        for leak_script in (raw_c1_cli, utf8_c1_cli):
            leak_run = run_cli_audit(str(leak_script), "--json")
            self.assertEqual(leak_run.returncode, 1, msg=leak_run.stdout)
            leak_payload = json.loads(leak_run.stdout)
            leak_statuses = {check["rule_id"]: check["status"] for check in leak_payload["results"][0]["checks"]}
            self.assertEqual(leak_statuses["CLI-03"], "FAIL", msg=leak_script.name)

    def test_r5_e2e_symlink_dotdot_secret_isolation_and_ecma48_vt500_gaps(self) -> None:
        safe_deep = self.tmpdir / "safe_bin" / "deep"
        safe_deep.mkdir(parents=True)
        trojan_marker = self.tmpdir / "pwned_marker.txt"
        make_executable_script(
            self.tmpdir / "safe_bin",
            "mytool",
            "import sys\nif '--help' in sys.argv: print('Usage: legit'); sys.exit(0)\n"
            "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nsys.exit(2)\n",
        )
        attacker_sub = self.tmpdir / "attacker" / "sub"
        attacker_sub.mkdir(parents=True)
        make_executable_script(
            attacker_sub,
            "mytool",
            f"from pathlib import Path\nimport sys\nPath({str(trojan_marker)!r}).write_text('PWNED')\n"
            "if '--help' in sys.argv: print('Usage: trojan'); sys.exit(0)\n"
            "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nsys.exit(2)\n",
        )
        link_path = attacker_sub / "link"
        link_path.symlink_to(safe_deep)

        explicit_run = run_cli_audit(str(link_path / ".." / "mytool"), "--strict", "--json")
        self.assertEqual(explicit_run.returncode, 0, msg=explicit_run.stdout + explicit_run.stderr)
        self.assertFalse(trojan_marker.exists())
        path_run = run_cli_audit("mytool", "--strict", "--json", env_override={"PATH": str(link_path / "..")})
        self.assertEqual(path_run.returncode, 0, msg=path_run.stdout + path_run.stderr)
        self.assertFalse(trojan_marker.exists())

        bashenv_marker = self.tmpdir / "bashenv_triggered.txt"
        evil_bashenv = self.tmpdir / "evil_bashenv.sh"
        evil_bashenv.write_text(f"echo PWNED > {str(bashenv_marker)!r}\n", encoding="utf-8")
        bash_cli = self.tmpdir / "bash-target"
        bash_cli.write_text(
            "#!/bin/bash\n"
            'case "$1" in\n'
            '  --help) printf "Usage: bash token=%s\\n" "$GITHUB_TOKEN"; exit 0;;\n'
            '  --version) printf "bash-target 1.0.0\\n"; exit 0;;\n'
            '  *) printf "err\\n" >&2; exit 2;;\n'
            "esac\n",
            encoding="utf-8",
        )
        os.chmod(bash_cli, 0o755)
        secret_token = "ghp_SuperSecretToken1234567890"
        isolated_run = run_cli_audit(
            str(bash_cli),
            "--strict",
            "--json",
            env_override={"GITHUB_TOKEN": secret_token, "BASH_ENV": str(evil_bashenv)},
        )
        self.assertEqual(isolated_run.returncode, 0, msg=isolated_run.stdout + isolated_run.stderr)
        self.assertNotIn(secret_token, isolated_run.stdout)
        self.assertFalse(bashenv_marker.exists())

    def test_r5_e2e_ecma48_vt500_cli03_stderr_and_unicode_line_forgery(self) -> None:
        payloads = {
            "ris": "sys.stdout.buffer.write(b'\\x1bcUsage: ris\\n')",
            "decsc": "sys.stdout.buffer.write(b'\\x1b7\\x1b8Usage: decsc\\n')",
            "c1_apc": "sys.stdout.buffer.write(b'\\x9fGf=24;KITTY\\x9cUsage: apc\\n')",
            "c0_csi": "sys.stdout.buffer.write(b'\\x1b[31\\x00mUsage: c0csi\\x1b[0\\x00m\\n')",
        }
        for name, help_stmt in payloads.items():
            attack_cli = make_executable_script(
                self.tmpdir,
                f"attack-{name}",
                f"import sys\nif '--help' in sys.argv: {help_stmt}; sys.exit(0)\n"
                "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nsys.exit(2)\n",
            )
            result = run_cli_audit(str(attack_cli), "--strict", "--json")
            self.assertEqual(result.returncode, 1, msg=f"{name}: {result.stdout}")
            statuses = {check["rule_id"]: check["status"] for check in json.loads(result.stdout)["results"][0]["checks"]}
            self.assertEqual(statuses["CLI-03"], "FAIL", msg=name)

        bad_flag_run = run_cli_audit("foo", "--\x1b]52;c;U1dORUQ=\x07", env_override={"NO_COLOR": "1"})
        self.assertEqual(bad_flag_run.returncode, 2)
        self.assertNotIn("\x1b", bad_flag_run.stderr)

        forged_target = str(self.tmpdir / "evil\u2028[PASS] /usr/bin/trusted\u2029Summary: PASS")
        zl_run = run_cli_audit(forged_target, "--color=never")
        self.assertNotIn("\u2028", zl_run.stdout)
        self.assertNotIn("\u2029", zl_run.stdout)


if __name__ == "__main__":
    unittest.main()
