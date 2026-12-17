# ---
# title: test-pipe-communication-constraints
# description: AE-09 명령줄 간 파이프 전용 통신 제약(FF-08 정적 격리 · CLI-06 블랙박스 JSON/NDJSON 봉투 프로브) 단위·통합 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] 명령줄 도구 간 직접 패키지 임포트·소켓/HTTP 서버/공유메모리 IPC·비표준 파이프 출력을 차단하는 FF-08과 CLI-06이
#   실제 위반을 정확히 적발하고 정상 파이프 도구는 오탐 없이 통과시키는지 기계적으로 증명해야 한다.
# [동작] 임시 저장소 픽스처에서 FF-08 위반 4종(타 CLI 패키지 import, socket, http.server, ../ importlib)과 정상 자체 패키지를
#   평가하고, CLI-06 순수 평가기 및 실제 cli-audit --pipe-probe 서브프로세스 실행을 검증한다.
# [확인] `python3 -B -m unittest discover -s tests -t . -p test_pipe_communication_constraints.py` 및 `arch-fitness.py --strict` 통과.
# [한계] 실제 외부 네트워크 소켓 실행은 테스트하지 않으며 AST 정적 규칙과 블랙박스 파이프 출력을 대상으로 한다.

"""Tests for AE-09 CLI-to-CLI pipe-only communication constraints (FF-08 and CLI-06)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from cli_audit.cli import main as cli_audit_main
from cli_audit.models import CheckStatus, ProbeOutcome
from cli_audit.pipe_rules import evaluate_pipe_json_outcome
from quality_gates.fitness import FitnessThresholds, evaluate_architecture_fitness


class TestPipeIsolationFitnessRule(unittest.TestCase):
    """Verify FF-08 catches cross-CLI imports, non-pipe IPC, and cross-repo dynamic loads."""

    def _run_fitness(self, source_code: str, *, package_dir: str = "my_tool", check_pipe: bool = True):
        with tempfile.TemporaryDirectory() as temp_directory:
            repo_root = Path(temp_directory)
            package_root = repo_root / package_dir
            package_root.mkdir(parents=True)
            (package_root / "__init__.py").write_text('"""Local package."""\n', encoding="utf-8")
            target_file = package_root / "worker.py"
            target_file.write_text(source_code, encoding="utf-8")
            thresholds = FitnessThresholds(check_naming=False, check_pipe_isolation=check_pipe)
            return evaluate_architecture_fitness(repo_root, [package_root], thresholds=thresholds, strict=True)

    def test_ff08_blocks_peer_cli_internal_package_import(self) -> None:
        report = self._run_fitness("import reqlint\n")
        rule_ids = [item.rule_id for item in report.violations]
        self.assertIn("FF-08", rule_ids)
        self.assertEqual(report.verdict, "FAIL")

    def test_ff08_blocks_socket_and_http_server_ipc(self) -> None:
        report = self._run_fitness("import socket\nfrom http.server import HTTPServer\n")
        ff08_symbols = {item.symbol_name for item in report.violations if item.rule_id == "FF-08"}
        self.assertIn("socket", ff08_symbols)
        self.assertIn("http.server", ff08_symbols)

    def test_ff08_blocks_shared_memory_ipc(self) -> None:
        report = self._run_fitness("from multiprocessing import shared_memory\n")
        ff08_symbols = {item.symbol_name for item in report.violations if item.rule_id == "FF-08"}
        self.assertIn("multiprocessing.shared_memory", ff08_symbols)

    def test_ff08_blocks_cross_repo_spec_from_file_location(self) -> None:
        code = 'import importlib.util\nspec = importlib.util.spec_from_file_location("peer", "../other/tool.py")\n'
        report = self._run_fitness(code)
        self.assertIn("FF-08", [item.rule_id for item in report.violations])

    def test_ff08_allows_own_package_and_subprocess_pipes(self) -> None:
        code = "import subprocess\nfrom reqlint import __name__ as local_name\n"
        report = self._run_fitness(code, package_dir="reqlint")
        ff08_items = [item for item in report.violations if item.rule_id == "FF-08"]
        self.assertEqual(ff08_items, [])

    def test_ff08_allows_nested_scripts_package_when_scanned_from_parent_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_directory:
            workspace_root = Path(temp_directory)
            nested_package = workspace_root / "subrepo" / "scripts" / "toolchain"
            nested_package.mkdir(parents=True)
            (nested_package / "__init__.py").write_text('"""Nested package."""\n', encoding="utf-8")
            (nested_package / "worker.py").write_text("from toolchain import __name__ as local_name\n", encoding="utf-8")
            thresholds = FitnessThresholds(check_naming=False, check_pipe_isolation=True)
            report = evaluate_architecture_fitness(workspace_root, [workspace_root / "subrepo"], thresholds=thresholds, strict=True)
            ff08_items = [item for item in report.violations if item.rule_id == "FF-08"]
            self.assertEqual(ff08_items, [])

    def test_ff08_can_be_disabled_for_explicit_daemon_repos(self) -> None:
        report = self._run_fitness("import socket\n", check_pipe=False)
        ff08_items = [item for item in report.violations if item.rule_id == "FF-08"]
        self.assertEqual(ff08_items, [])


class TestPipeJsonContractRule(unittest.TestCase):
    """Verify CLI-06 pure evaluator and end-to-end --pipe-probe execution."""

    def test_cli06_accepts_valid_json_envelope(self) -> None:
        payload = json.dumps({"schema_version": 1, "tool": "demo", "verdict": "PASS", "summary": {}, "items": []})
        result = evaluate_pipe_json_outcome(ProbeOutcome(0, payload, ""))
        self.assertEqual(result.rule_id, "CLI-06")
        self.assertEqual(result.status, CheckStatus.PASS.value)

    def test_cli06_accepts_valid_ndjson_stream(self) -> None:
        line_one = json.dumps({"schema_version": 1, "tool": "demo", "status": "ok"})
        line_two = json.dumps({"schema_version": 1, "tool": "demo", "status": "warn"})
        result = evaluate_pipe_json_outcome(ProbeOutcome(0, f"{line_one}\n{line_two}\n", ""))
        self.assertEqual(result.status, CheckStatus.PASS.value)

    def test_cli06_rejects_missing_envelope_fields_and_ansi_escapes(self) -> None:
        missing = evaluate_pipe_json_outcome(ProbeOutcome(0, json.dumps({"ok": True}), ""))
        self.assertEqual(missing.status, CheckStatus.FAIL.value)
        escaped = evaluate_pipe_json_outcome(
            ProbeOutcome(0, json.dumps({"schema_version": 1, "tool": "demo", "verdict": "PASS"}), "\x1b[31merr\x1b[0m"),
        )
        self.assertEqual(escaped.status, CheckStatus.FAIL.value)

    def test_cli_audit_self_pipe_probe_passes(self) -> None:
        cli_audit_script = str(Path(__file__).resolve().parent.parent / "cli-audit.py")
        probe_arguments = f"--format json {cli_audit_script}"
        captured_stdout = io.StringIO()
        with redirect_stdout(captured_stdout):
            exit_code = cli_audit_main([cli_audit_script, "--pipe-probe", probe_arguments, "--strict", "--format", "json"])
        self.assertEqual(exit_code, 0)
        envelope = json.loads(captured_stdout.getvalue())
        self.assertEqual(envelope["verdict"], "PASS")
        self.assertEqual(envelope["schema_version"], 1)
        self.assertEqual(envelope["tool"], "cli-audit")
        self.assertEqual(len(envelope["items"]), 1)


if __name__ == "__main__":
    unittest.main()
