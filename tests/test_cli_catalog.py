# ---
# title: test-cli-catalog
# description: 선언적 bin-cli-catalog.json · cli-catalog CLI · CLI-07(JSON Schema 2020-12) · CLI-08(6절 도움말) 단위·통합 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] A안+얇은 카탈로그 조회 명령의 핵심 불변식(카탈로그 스키마 유효성, 파이프 호환 계산, cli-catalog 5개 하위 명령,
#   CLI-07 JSON Schema 2020-12 검증, CLI-08 6절 도움말 감사, --catalog 모드)을 결정론적으로 회귀 방지한다.
# [동작] 순수 도메인 평가기 단위 테스트와 임시 디렉터리/실제 cli-catalog.py·cli-audit.py 통합 테스트를 실행한다.
# [확인] python3 -B -m unittest discover -s tests -p test_cli_catalog.py 및 /usr/bin/python3 Python 3.9 호환 통과.
# [한계] 실제 외부 프로세스 14종 전체 --catalog 실행은 운영 환경 검증 단계에서 수행한다.

"""Unit and integration tests for cli-catalog, CLI-07, CLI-08, and --catalog audit mode."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cli_audit.cli import main as cli_audit_main
from cli_audit.models import CheckStatus, ProbeOutcome
from cli_audit.schema_rules import (
    evaluate_broken_pipe_outcome,
    evaluate_help_contract_outcome,
    evaluate_pipe_schema_outcome,
)
from cli_catalog.cli import main as cli_catalog_main
from cli_catalog.models import (
    DEFAULT_CATALOG_PATH,
    DEFAULT_SCHEMAS_DIR,
    load_catalog,
    validate_catalog_dict,
)
from cli_catalog.queries import (
    compute_pipe_compatibility,
    list_catalog_commands,
    load_schema_document,
    parse_stdin_command_names,
    verify_catalog_integrity,
)


class TestCatalogModelsAndQueries(unittest.TestCase):
    """Verify catalog schema loader, filters, pipe compatibility, and parity verification."""

    def test_default_catalog_loads_and_covers_self_and_oss_commands(self) -> None:
        catalog = load_catalog(DEFAULT_CATALOG_PATH)
        self.assertEqual(catalog.schema_version, 1)
        self.assertGreaterEqual(len(catalog.commands), 17)
        self.assertGreaterEqual(len(catalog.oss_commands), 39)
        self.assertGreaterEqual(len(catalog.builtin_commands), 20)
        self_names = {entry.command_name for entry in catalog.commands}
        self.assertTrue({"cli-catalog", "cli-audit", "req-lint", "eng-standards", "troubleshooting", "upkeep"} <= self_names)
        builtins = list_catalog_commands(catalog, kind="builtin")
        self.assertTrue(all(item["origin"] == "os-builtin" for item in builtins))
        self.assertIn("cd", {item["cmd"] for item in builtins})

    def test_validate_catalog_rejects_missing_keys_and_duplicate_commands(self) -> None:
        self.assertTrue(validate_catalog_dict("not-a-dict"))
        self.assertTrue(validate_catalog_dict({"schema_version": 1}))
        raw_catalog = json.loads(DEFAULT_CATALOG_PATH.read_text(encoding="utf-8"))
        raw_catalog["commands"].append(dict(raw_catalog["commands"][0]))
        issues = validate_catalog_dict(raw_catalog)
        self.assertTrue(any("duplicate command name" in issue for issue in issues))

    def test_list_filters_and_pipe_compatibility_computation(self) -> None:
        catalog = load_catalog(DEFAULT_CATALOG_PATH)
        governance = list_catalog_commands(catalog, kind="self", domain="governance")
        self.assertIn("cli-audit", {item["cmd"] for item in governance})
        self.assertIn("cli-catalog", {item["cmd"] for item in governance})

        compatibility = compute_pipe_compatibility(catalog, "work-order")
        downstream_names = {item["cmd"] for item in compatibility["downstream"]}
        self.assertIn("agent-orchestrator", downstream_names)
        self.assertTrue(compatibility["recipes"])

    def test_parse_stdin_command_names_handles_lines_json_and_ndjson(self) -> None:
        self.assertEqual(parse_stdin_command_names("req-lint\ncli-audit\nreq-lint\n"), ["req-lint", "cli-audit"])
        envelope = json.dumps({"schema_version": 1, "items": [{"cmd": "ck"}, {"cmd": "work-order"}]})
        self.assertEqual(parse_stdin_command_names(envelope), ["ck", "work-order"])
        ndjson = json.dumps({"cmd": "source-header"}) + "\n" + json.dumps({"cmd": "req-lint"}) + "\n"
        self.assertEqual(parse_stdin_command_names(ndjson), ["source-header", "req-lint"])

    def test_verify_catalog_integrity_detects_missing_and_extra_bin_links(self) -> None:
        with tempfile.TemporaryDirectory() as temp_directory:
            fake_bin = Path(temp_directory) / "bin"
            fake_bin.mkdir()
            (fake_bin / "extra-unlisted").symlink_to("/bin/true")
            verdict, summary, findings = verify_catalog_integrity(
                DEFAULT_CATALOG_PATH,
                bin_dir=fake_bin,
                schemas_dir=DEFAULT_SCHEMAS_DIR,
            )
            self.assertEqual(verdict, "FAIL")
            self.assertGreater(summary["errors"], 0)
            codes = {item["code"] for item in findings}
            self.assertIn("UNCATALOGED_BIN_COMMAND", codes)
            self.assertIn("MISSING_BIN_SYMLINK", codes)

    def test_load_schema_document_returns_draft_2020_12(self) -> None:
        envelope_schema = load_schema_document(DEFAULT_SCHEMAS_DIR, "envelope")
        self.assertIn("2020-12", str(envelope_schema.get("$schema", "")))
        with self.assertRaises(ValueError):
            load_schema_document(DEFAULT_SCHEMAS_DIR, "nonexistent")


class TestSchemaAndHelpContractRules(unittest.TestCase):
    """Verify CLI-07 (JSON Schema 2020-12) and CLI-08 (6-section help) pure evaluators."""

    def test_cli07_validates_envelope_and_ndjson_strictly(self) -> None:
        valid_envelope = json.dumps({
            "schema_version": 1,
            "tool": "demo",
            "command": "list",
            "verdict": "PASS",
            "summary": {"count": 1},
            "items": [{"cmd": "demo"}],
        })
        self.assertEqual(evaluate_pipe_schema_outcome(ProbeOutcome(0, valid_envelope, "")).status, CheckStatus.PASS.value)

        missing_command = json.dumps({"schema_version": 1, "tool": "demo", "verdict": "PASS", "summary": {}, "items": []})
        failed = evaluate_pipe_schema_outcome(ProbeOutcome(0, missing_command, ""))
        self.assertEqual(failed.status, CheckStatus.FAIL.value)
        self.assertIn("command", failed.detail)

        valid_ndjson = json.dumps({"schema_version": 1, "tool": "demo", "command": "list", "verdict": "PASS", "cmd": "a"}) + "\n"
        self.assertEqual(evaluate_pipe_schema_outcome(ProbeOutcome(0, valid_ndjson, "")).status, CheckStatus.PASS.value)

    def test_cli08_checks_six_section_help_and_blocks_decorative_banners(self) -> None:
        good_help = (
            "demo — example tool\n\n"
            "Usage:\n  demo list [--json]\n\n"
            "Examples:\n  demo list --json\n\n"
            "Options:\n  -h, --help\n  -V, --version\n  --json\n\n"
            "Exit Codes:\n  0 ok\n"
        )
        self.assertEqual(evaluate_help_contract_outcome(ProbeOutcome(0, good_help, "")).status, CheckStatus.PASS.value)

        banner_help = "=" * 40 + "\n" + good_help
        banner_result = evaluate_help_contract_outcome(ProbeOutcome(0, banner_help, ""))
        self.assertEqual(banner_result.status, CheckStatus.WARN.value)
        self.assertIn("banner", banner_result.detail)


class TestCliCatalogAndAuditIntegration(unittest.TestCase):
    """End-to-end tests for cli-catalog subcommands and cli-audit CLI-01~CLI-08 self-check."""

    def test_cli_catalog_subcommands_emit_valid_envelopes(self) -> None:
        for argv, expected_command in (
            (["list", "--kind", "self", "--json"], "list"),
            (["show", "cli-catalog", "--json"], "show"),
            (["pipes", "work-order", "--json"], "pipes"),
            (["schema", "envelope", "--json"], "schema"),
        ):
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                exit_code = cli_catalog_main(argv)
            self.assertEqual(exit_code, 0, argv)
            payload = json.loads(buffer.getvalue())
            self.assertEqual((payload["schema_version"], payload["tool"], payload["command"], payload["verdict"]), (1, "cli-catalog", expected_command, "PASS"))

    def test_cli_catalog_show_unknown_returns_exit_1_error_envelope(self) -> None:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = cli_catalog_main(["show", "does-not-exist", "--json"])
        self.assertEqual(exit_code, 1)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["verdict"], "FAIL")
        self.assertEqual(payload["error"]["code"], "NOT_FOUND")

    def test_cli_audit_self_and_cli_catalog_pass_all_8_rules(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        catalog_script = str(repo_root / "cli-catalog.py")
        audit_script = str(repo_root / "cli-audit.py")
        for target_script, probe in (
            (catalog_script, "list --kind self --json"),
            (audit_script, f"--format json {audit_script}"),
        ):
            out_buffer, err_buffer = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buffer), redirect_stderr(err_buffer):
                exit_code = cli_audit_main([target_script, "--pipe-probe", probe, "--help-contract", "--strict", "--json"])
            self.assertEqual(exit_code, 0, out_buffer.getvalue() + err_buffer.getvalue())
            payload = json.loads(out_buffer.getvalue())
            self.assertEqual(payload["verdict"], "PASS")
            self.assertEqual(payload["command"], "audit")
            check_ids = [check["rule_id"] for check in payload["items"][0]["checks"]]
            self.assertEqual(check_ids, ["CLI-01", "CLI-02", "CLI-03", "CLI-04", "CLI-05", "CLI-06", "CLI-07", "CLI-08"])

    def test_cli09_broken_pipe_evaluator_and_end_to_end_probe(self) -> None:
        self.assertEqual(evaluate_broken_pipe_outcome(ProbeOutcome(141, "", "")).status, "PASS")
        self.assertEqual(evaluate_broken_pipe_outcome(ProbeOutcome(-13, "", "")).status, "PASS")
        self.assertEqual(evaluate_broken_pipe_outcome(ProbeOutcome(0, "", "")).status, "FAIL")
        self.assertEqual(
            evaluate_broken_pipe_outcome(ProbeOutcome(120, "", "BrokenPipeError: [Errno 32]")).status,
            "FAIL",
        )
        repo_root = Path(__file__).resolve().parent.parent
        catalog_script = str(repo_root / "cli-catalog.py")
        out_buffer, err_buffer = io.StringIO(), io.StringIO()
        with redirect_stdout(out_buffer), redirect_stderr(err_buffer):
            exit_code = cli_audit_main([catalog_script, "--broken-pipe", "--strict", "--json"])
        self.assertEqual(exit_code, 0, out_buffer.getvalue() + err_buffer.getvalue())
        checks = json.loads(out_buffer.getvalue())["items"][0]["checks"]
        cli09 = next(check for check in checks if check["rule_id"] == "CLI-09")
        self.assertEqual(cli09["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
