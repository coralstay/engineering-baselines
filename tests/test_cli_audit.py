# ---
# title: test-cli-audit
# description: cli-audit.py의 CLI-01~CLI-05 블랙박스 계약 규칙·JSON 출력·strict 모드·자기 감사를 검증하는 테스트 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] cli-audit.py가 정상 CLI·규칙 위반 CLI(ANSI 누출·미처리 Traceback·--help 실패·--version 누락·미존재 명령)를
#   정확히 판정하고 스스로의 CLI 계약도 준수함을 회귀 없이 보장하기 위해 단위·통합 테스트가 필요하다.
# [동작] 입력: 임시 디렉토리에 생성한 모의 실행 스크립트(정상·위반 케이스별)와 실제 cli-audit.py 경로 →
#   처리: unittest로 audit_target() 및 subprocess 실행 결과를 규칙 ID·종료 코드·JSON 스키마별로 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `/usr/bin/python3 -m unittest discover -s tests -v` 및 `ruff check` · `source-header lint --strict` 통과.
# [한계] POSIX 환경(macOS/Linux)의 실행 권한(chmod +x)과 Python 3.9 인터프리터를 전제로 하며 Windows .exe/.bat은 다루지 않는다.

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_AUDIT = REPO_ROOT / "cli-audit.py"


def make_executable_script(directory: Path, name: str, body: str, executable: bool = True) -> Path:
    path = directory / name
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    mode = stat.S_IRUSR | stat.S_IWUSR
    if executable:
        mode |= stat.S_IXUSR
    os.chmod(path, mode)
    return path


def run_cli_audit(*args: str, env_override: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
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
        check=False,
    )


class CliAuditTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_self_audit_passes_strict_json(self) -> None:
        proc = run_cli_audit(str(CLI_AUDIT), "--strict", "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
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
        proc = run_cli_audit(str(script), "--strict", "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout)
        payload = json.loads(proc.stdout)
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
        proc = run_cli_audit(str(script), "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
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
        proc = run_cli_audit(str(script), "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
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
        proc = run_cli_audit(str(script), "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-04"], "FAIL")

    def test_non_executable_and_missing_target_fail_cli_05(self) -> None:
        non_exec = make_executable_script(
            self.tmpdir,
            "not-exec-cli",
            "print('hi')\n",
            executable=False,
        )
        proc = run_cli_audit(str(non_exec), "definitely_missing_binary_xyz_999", "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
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
        proc = run_cli_audit(str(script), "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        statuses = {c["rule_id"]: c["status"] for c in payload["results"][0]["checks"]}
        self.assertEqual(statuses["CLI-01"], "FAIL")

    def test_timeout_protection_catches_hanging_cli(self) -> None:
        script = make_executable_script(
            self.tmpdir,
            "hang-cli",
            (
                "import time\n"
                "time.sleep(5)\n"
            ),
        )
        proc = run_cli_audit(str(script), "--timeout", "0.2", "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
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
        proc = run_cli_audit(str(CLI_AUDIT), env_override={"NO_COLOR": "1", "FORCE_COLOR": "1"})
        self.assertEqual(proc.returncode, 0, msg=proc.stdout)
        self.assertNotIn("\x1b[", proc.stdout)
        self.assertIn("Summary: PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
