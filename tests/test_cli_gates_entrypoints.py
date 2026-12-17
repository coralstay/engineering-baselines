# ---
# title: test-cli-gates-entrypoints
# description: arch-fitness.py 및 mut-audit.py CLI 게이트 진입점 고살상률 단위 테스트(FAIL exit 1 · 경계값 · 플래그 전파)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] arch-fitness.py(41.18%)와 mut-audit.py(55.26%)가 FAIL 시 exit 0 반환, --no-naming/--no-coverage-guided 반전,
#   --workers 상하한 삭제, --update-baseline 가드 삭제 변이를 통과시키고 있었다.
#   고속 인프로세스 단위 테스트로 두 CLI 게이트 진입점의 Mutation Score >= 85%를 보장한다.
#   참고 도서: 테스트 주도 개발(Kent Beck), 유닛 테스팅 단위 테스트(Vladimir Khorikov), 레거시코드활용전략(Michael Feathers).
#   참고 논문·표준: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf),
#   ISO/IEC/IEEE 29119-4:2021, ISTQB CTFL v4.0.1 §4.3, POSIX.1-2024 §12.2.
# [동작] 입력: arch-fitness.py 및 mut-audit.py 동적 적재 모듈, 임시 저장소, 모의 리포트 →
#   처리: 인자 경계 검증, 임계값/플래그 조립, 래칫 갱신 가드, JSON/텍스트 출력, PASS/FAIL/ERROR 종료 코드 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_cli_gates_entrypoints.py -v`, `tests/test_quality_gates_mutation.py`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 실제 프로세스 시그널(SIGINT/SIGTERM) 통합 테스트는 tests/test_concurrency_and_signals.py에서 별도 검증한다.

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from quality_gates.mutation_models import MutationReport
from quality_gates.shared import GateConfig
from tests.support import ARCH_FITNESS_SCRIPT, MUT_AUDIT_SCRIPT, DummyStream


def _load_script_module(module_name: str, script_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    assert spec is not None and spec.loader is not None
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


class ArchFitnessCliEntrypointTests(unittest.TestCase):
    """High-kill-rate unit tests for arch-fitness.py CLI parsing, flags, ratchet, and exit codes."""

    def test_parser_thresholds_validation_and_path_helpers(self) -> None:
        arch_mod = _load_script_module("arch_fitness_under_test", ARCH_FITNESS_SCRIPT)
        parser = arch_mod.build_parser(color_enabled=False)
        self.assertEqual(parser.prog, "arch-fitness")
        self.assertIsNotNone(arch_mod.build_parser())
        if sys.version_info >= (3, 14):
            self.assertIs(arch_mod.build_parser(color_enabled=False).color, False)
            self.assertIs(arch_mod.build_parser(color_enabled=True).color, True)

        parsed_default = parser.parse_args(["sample.py"])
        default_thresholds = arch_mod._build_thresholds(parsed_default)
        self.assertEqual(
            (
                default_thresholds.max_function_lines,
                default_thresholds.max_parameters,
                default_thresholds.max_nesting_depth,
                default_thresholds.max_cyclomatic_complexity,
                default_thresholds.max_internal_fan_out,
                default_thresholds.max_total_imports,
                default_thresholds.target_python,
                default_thresholds.check_naming,
            ),
            (65, 7, 3, 12, 12, 15, "3.9", True),
        )
        no_naming_args = parser.parse_args(
            [
                "--no-naming",
                "--max-lines",
                "1",
                "--max-params",
                "1",
                "--max-nesting",
                "1",
                "--max-cc",
                "1",
                "--max-fan-out",
                "0",
                "--max-imports",
                "0",
                "--target-python",
                "3.10",
            ]
        )
        arch_mod._validate_arguments(parser, no_naming_args)
        custom_thresholds = arch_mod._build_thresholds(no_naming_args)
        self.assertFalse(custom_thresholds.check_naming)
        self.assertEqual((custom_thresholds.max_function_lines, custom_thresholds.target_python), (1, "3.10"))

        for bad_argv in (
            ["--max-lines", "0"],
            ["--max-params", "0"],
            ["--max-nesting", "0"],
            ["--max-cc", "0"],
            ["--max-fan-out", "-1"],
            ["--max-imports", "-1"],
            ["--target-python", "bad"],
        ):
            bad_args = parser.parse_args(bad_argv)
            with mock.patch("sys.stderr", new=io.StringIO()):
                with self.assertRaises(SystemExit) as exit_info:
                    arch_mod._validate_arguments(parser, bad_args)
            self.assertEqual(exit_info.exception.code, 2, msg=f"argv={bad_argv!r}")

    def test_arch_fitness_safepath_bootstrap_and_parser_stream(self) -> None:
        arch_mod = _load_script_module("arch_fitness_stream_test", ARCH_FITNESS_SCRIPT)
        safe_env = dict(os.environ)
        safe_env["PYTHONSAFEPATH"] = "1"
        safe_env.pop("PYTHONPATH", None)
        boot = subprocess.run(
            [sys.executable, "-B", str(ARCH_FITNESS_SCRIPT), "--version"],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            env=safe_env,
            check=False,
        )
        self.assertEqual(boot.returncode, 0, msg=boot.stderr)

        seen_streams: list[object] = []
        tty_stdout = DummyStream(True)
        non_tty_stderr = DummyStream(False)
        with (
            mock.patch.object(arch_mod, "should_colorize_stream", side_effect=lambda pref, stream=None: seen_streams.append(stream) or False),
            mock.patch("sys.stdout", tty_stdout),
            mock.patch("sys.stderr", non_tty_stderr),
        ):
            with self.assertRaises(SystemExit):
                arch_mod._execute_cli(["--help"])
            with self.assertRaises(SystemExit):
                arch_mod._execute_cli(["--unknown-arch-opt"])
        self.assertIs(seen_streams[0], tty_stdout)
        self.assertIs(seen_streams[1], non_tty_stderr)

    def test_baseline_resolution_existing_paths_and_execute_cli_verdicts(self) -> None:
        arch_mod = _load_script_module("arch_fitness_exec_test", ARCH_FITNESS_SCRIPT)
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            bad_file = root / "bad.py"
            bad_file.write_text("def sample(rc: int) -> int:\n    return rc + 1\n", encoding="utf-8")
            abs_baseline = root / "explicit.json"
            empty_config = GateConfig(source_paths=(), exclude_globs=(), baseline_path=None)
            config_with_base = GateConfig(source_paths=(), exclude_globs=(), baseline_path="rel.json")

            self.assertIsNone(arch_mod._resolve_baseline_path(root, None, empty_config))
            self.assertEqual(arch_mod._resolve_baseline_path(root, None, config_with_base), root / "rel.json")
            self.assertEqual(arch_mod._resolve_baseline_path(root, str(abs_baseline), config_with_base), abs_baseline)

            with self.assertRaises(ValueError):
                arch_mod._validate_existing_paths(root, [])
            with self.assertRaises(ValueError):
                arch_mod._validate_existing_paths(root, ["missing.py"])
            self.assertEqual(arch_mod._validate_existing_paths(root, ["bad.py", str(bad_file)]), [Path("bad.py"), bad_file])

            with mock.patch("sys.stdout", new=io.StringIO()) as fail_out:
                fail_code = arch_mod._execute_cli(["--repo-root", str(root), "--strict", "--color=never", "bad.py"])
                self.assertEqual(fail_code, 1)
                self.assertIn("Architecture Fitness: FAIL", fail_out.getvalue())

            with mock.patch("sys.stdout", new=io.StringIO()) as no_name_out:
                pass_code = arch_mod._execute_cli(["--repo-root", str(root), "--strict", "--no-naming", "--json", "bad.py"])
                self.assertEqual(pass_code, 0)
                self.assertIn('\n  "verdict": "PASS"', no_name_out.getvalue())
                self.assertEqual(json.loads(no_name_out.getvalue())["verdict"], "PASS")

            with mock.patch("sys.stderr", new=io.StringIO()) as err_stream:
                missing_base_code = arch_mod._execute_cli(["--repo-root", str(root), "--update-baseline", "bad.py"])
                self.assertEqual(missing_base_code, 2)
                self.assertIn("--update-baseline requires --baseline", err_stream.getvalue())

            with mock.patch("sys.stdout", new=io.StringIO()):
                update_code = arch_mod._execute_cli(
                    ["--repo-root", str(root), "--strict", "--baseline", str(abs_baseline), "--update-baseline", "bad.py"]
                )
                self.assertEqual(update_code, 1)
                self.assertTrue(abs_baseline.is_file())
                with mock.patch.object(arch_mod, "save_ratchet_baseline") as save_spy:
                    ratcheted_code = arch_mod._execute_cli(
                        ["--repo-root", str(root), "--strict", "--baseline", str(abs_baseline), "bad.py"]
                    )
                    self.assertEqual(ratcheted_code, 0)
                    self.assertEqual(save_spy.call_count, 0)
                self.assertEqual(arch_mod.main(["--version"]), 0)


def _make_mutation_report(*, verdict: str, killed: int, error: int, score: float) -> MutationReport:
    return MutationReport(
        schema_version=1,
        tool="mut-audit",
        version="0.2.0",
        target_files=("sample.py",),
        baseline_duration_seconds=0.1,
        total_candidates=killed + error,
        killed_count=killed,
        timeout_count=0,
        survived_count=0,
        equivalent_count=0,
        uncovered_count=0,
        error_count=error,
        mutation_score_percent=score,
        outcomes=(),
        min_score_percent=85.0,
        verdict=verdict,
    )


class MutAuditCliEntrypointTests(unittest.TestCase):
    """High-kill-rate unit tests for mut-audit.py CLI validation, flags, and exit codes."""

    def test_parser_argument_bounds_target_and_test_command_resolution(self) -> None:
        mut_mod = _load_script_module("mut_audit_under_test", MUT_AUDIT_SCRIPT)
        parser = mut_mod.build_parser(color_enabled=False)
        self.assertEqual(parser.prog, "mut-audit")
        self.assertEqual(parser.parse_args([]).workers, 1)
        self.assertIsNotNone(mut_mod.build_parser())
        if sys.version_info >= (3, 14):
            self.assertIs(mut_mod.build_parser(color_enabled=False).color, False)
            self.assertIs(mut_mod.build_parser(color_enabled=True).color, True)

        for valid_argv in (
            ["--workers", "1", "--min-score", "0", "--max-mutants", "1", "--timeout", "0.1"],
            ["--workers", "16", "--min-score", "100", "--timeout", "3600"],
        ):
            mut_mod._validate_arguments(parser, parser.parse_args(valid_argv))

        for bad_argv in (
            ["--workers", "0"],
            ["--workers", "17"],
            ["--min-score", "-0.1"],
            ["--min-score", "100.1"],
            ["--min-score", "nan"],
            ["--max-mutants", "0"],
            ["--timeout", "0"],
            ["--timeout", "-1"],
            ["--timeout", "3600.1"],
            ["--timeout", "inf"],
        ):
            bad_args = parser.parse_args(bad_argv)
            with mock.patch("sys.stderr", new=io.StringIO()):
                with self.assertRaises(SystemExit) as exit_info:
                    mut_mod._validate_arguments(parser, bad_args)
            self.assertEqual(exit_info.exception.code, 2, msg=f"argv={bad_argv!r}")

        self.assertEqual(mut_mod._resolve_test_command(None, ("-m", "unittest")), ("-m", "unittest"))
        self.assertEqual(mut_mod._resolve_test_command("-B -m unittest -f", ()), ("-B", "-m", "unittest", "-f"))
        with self.assertRaises(ValueError):
            mut_mod._resolve_test_command(None, ())
        with self.assertRaises(ValueError):
            mut_mod._resolve_test_command("   ", ("-m", "unittest"))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            sample = root / "sample.py"
            sample.write_text("value = 1\n", encoding="utf-8")
            self.assertEqual(mut_mod._resolve_relative_targets(root, ["sample.py"]), (Path("sample.py"),))
            self.assertEqual(mut_mod._resolve_relative_targets(root, [str(sample)]), (Path("sample.py"),))
            with self.assertRaises(ValueError):
                mut_mod._resolve_relative_targets(root, [])
            with self.assertRaises(ValueError):
                mut_mod._resolve_relative_targets(root, ["absent.py"])

    def test_execute_cli_verdict_exit_codes_coverage_flag_and_diff_only(self) -> None:
        mut_mod = _load_script_module("mut_audit_exec_test", MUT_AUDIT_SCRIPT)
        captured_configs: list[Any] = []

        def _fake_runner(config: Any, *, cancel_event: Any = None) -> MutationReport:
            del cancel_event
            captured_configs.append(config)
            return current_report[0]

        current_report = [_make_mutation_report(verdict="PASS", killed=10, error=0, score=100.0)]
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            (root / "sample.py").write_text("value = 1\n", encoding="utf-8")
            with (
                mock.patch.object(mut_mod, "run_mutation_audit", side_effect=_fake_runner),
                mock.patch.object(mut_mod, "collect_git_changed_lines", return_value={Path("sample.py"): frozenset({1})}) as diff_spy,
            ):
                with mock.patch("sys.stdout", new=io.StringIO()) as json_out:
                    pass_code = mut_mod._execute_cli(
                        ["--repo-root", str(root), "--no-coverage-guided", "--diff-only", "HEAD", "--json", "sample.py"],
                        threading.Event(),
                    )
                    self.assertEqual(pass_code, 0)
                    self.assertIn('\n  "verdict": "PASS"', json_out.getvalue())
                    self.assertEqual(json.loads(json_out.getvalue())["verdict"], "PASS")
                self.assertFalse(captured_configs[-1].coverage_guided)
                self.assertEqual(captured_configs[-1].allowed_lines_by_file, {Path("sample.py"): frozenset({1})})
                diff_spy.assert_called_once()

                current_report[0] = _make_mutation_report(verdict="FAIL", killed=5, error=0, score=50.0)
                with mock.patch("sys.stdout", new=io.StringIO()) as text_out:
                    fail_code = mut_mod._execute_cli(
                        ["--repo-root", str(root), "--min-score", "85", "--color=never", "sample.py"],
                        threading.Event(),
                    )
                    self.assertEqual(fail_code, 1)
                    self.assertIn("Mutation Score: 50.00%", text_out.getvalue())
                self.assertTrue(captured_configs[-1].coverage_guided)

                current_report[0] = _make_mutation_report(verdict="PASS", killed=0, error=0, score=100.0)
                with mock.patch("sys.stdout", new=io.StringIO()):
                    self.assertEqual(mut_mod._execute_cli(["--repo-root", str(root), "sample.py"], threading.Event()), 0)

                current_report[0] = _make_mutation_report(verdict="FAIL", killed=0, error=1, score=0.0)
                with mock.patch("sys.stdout", new=io.StringIO()):
                    self.assertEqual(mut_mod._execute_cli(["--repo-root", str(root), "sample.py"], threading.Event()), 2)

                current_report[0] = _make_mutation_report(verdict="FAIL", killed=1, error=1, score=100.0)
                with mock.patch("sys.stdout", new=io.StringIO()):
                    self.assertEqual(mut_mod._execute_cli(["--repo-root", str(root), "sample.py"], threading.Event()), 1)

            with mock.patch("sys.stderr", new=io.StringIO()) as error_stream:
                self.assertEqual(mut_mod._execute_cli(["--repo-root", str(root), "nope.py"], threading.Event()), 2)
                self.assertIn("does not exist", error_stream.getvalue())
            with mock.patch("sys.stdout", new=io.StringIO()):
                self.assertEqual(mut_mod.main(["--version"]), 0)

    def test_mut_audit_parser_stream_selection(self) -> None:
        mut_mod = _load_script_module("mut_audit_stream_test", MUT_AUDIT_SCRIPT)
        safe_env = dict(os.environ)
        safe_env["PYTHONSAFEPATH"] = "1"
        safe_env.pop("PYTHONPATH", None)
        boot = subprocess.run(
            [sys.executable, "-B", str(MUT_AUDIT_SCRIPT), "--version"],
            cwd=tempfile.gettempdir(),
            capture_output=True,
            text=True,
            env=safe_env,
            check=False,
        )
        self.assertEqual(boot.returncode, 0, msg=boot.stderr)
        seen_streams: list[object] = []
        tty_stdout = DummyStream(True)
        non_tty_stderr = DummyStream(False)
        with (
            mock.patch.object(mut_mod, "should_colorize_stream", side_effect=lambda pref, stream=None: seen_streams.append(stream) or False),
            mock.patch("sys.stdout", tty_stdout),
            mock.patch("sys.stderr", non_tty_stderr),
        ):
            with self.assertRaises(SystemExit):
                mut_mod._execute_cli(["--help"], threading.Event())
            with self.assertRaises(SystemExit):
                mut_mod._execute_cli(["--unknown-mut-opt"], threading.Event())
        self.assertIs(seen_streams[0], tty_stdout)
        self.assertIs(seen_streams[1], non_tty_stderr)


if __name__ == "__main__":
    unittest.main()
