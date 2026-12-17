# ---
# title: test-advanced-strategies
# description: 고급 테스트 전략 4종(Stateful Model-Based · Metamorphic MR1~MR7/MT-1~2 · Differential Py3.9/ECMA-48 · NIST Pairwise)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 단위 예제 테스트로 놓치기 쉬운 다중 스텝 상태 전이, 변성 관계(엄격성·중복·경로·타임아웃·환경잡음·병렬성),
#   Python 3.9↔3.14 런타임 차분, 클린룸 ECMA-48 오라클 차분, NIST 2-way Pairwise 조합을 독립 모듈로 상시 검증한다.
#   참고 도서: 유닛 테스팅 단위 테스트, Building Evolutionary Architectures 2nd Ed., 리팩터링 2판.
#   참고 논문·표준: Chen et al. 2018 Metamorphic Testing, NIST SP 800-142, McKeeman 1998 Differential Testing.
# [동작] 입력: 합성 CLI 워크스페이스 상태기계, 변성 입력 쌍, Python 3.9/3.14 런타임, 2-way 커버링 어레이 →
#   처리: 4종 고급 테스트 불변식 단언(Hypothesis 미설치 시 stdlib 모델 러너 폴백, .hypothesis 캐시 미생성) →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_advanced_strategies.py -v`, `pytest -p no:cacheprovider`, `arch-fitness.py --strict` 통과.
# [한계] Python 3.9 차분 테스트는 `/usr/bin/python3`가 존재하는 환경에서만 교차 실행한다.

from __future__ import annotations

import json
import os
import random
import stat
import tempfile
import unicodedata
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cli_audit import (
    CheckResult,
    ColorPreference,
    JsonReportRenderer,
    TargetReport,
    TerminalColorPolicy,
    TextReportRenderer,
    build_audit_report,
    find_terminal_escapes,
    strip_terminal_escapes,
)
from quality_gates.fitness import evaluate_architecture_fitness
from tests.support import (
    ARCH_FITNESS_SCRIPT,
    CLI_AUDIT_SCRIPT,
    REPO_ROOT,
    SYSTEM_PY39,
    DummyStream,
    cleanroom_strip_ecma48,
    generate_pairwise_covering_array,
    make_script,
    run_tool,
)

try:
    from hypothesis import settings as hyp_settings
    from hypothesis import strategies as hyp_strategies
    from hypothesis.stateful import (
        RuleBasedStateMachine,
        invariant,
        rule,
        run_state_machine_as_test,
    )

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


class _CliWorkspaceModel:
    """Abstract oracle model for CliWorkspaceStateMachine (4 invariants per step)."""

    MODES = ("compliant", "no_version", "ansi_leak", "pty_ansi_leak", "traceback", "sigsegv_139", "broken_symlink")

    def __init__(self, workspace_dir: Path, fake_home: Path) -> None:
        self.workspace_dir = workspace_dir
        self.fake_home = fake_home
        self.targets: dict[str, tuple[str, bool]] = {}
        self.color_env: dict[str, str] = {"NO_COLOR": "1", "TERM": "xterm-256color"}

    def _script_for_mode(self, mode: str) -> str:
        scripts = {
            "compliant": (
                "import os, sys\n"
                "if '--help' in sys.argv:\n"
                "    print('Usage: ok' if os.environ.get('NO_COLOR') else '\\x1b[32mUsage: ok\\x1b[0m')\n"
                "    sys.exit(0)\n"
                "if '--version' in sys.argv: print('ok 1.0.0'); sys.exit(0)\n"
                "print('bad', file=sys.stderr); sys.exit(2)\n"
            ),
            "no_version": (
                "import sys\nif '--help' in sys.argv: print('Usage: no-ver'); sys.exit(0)\n"
                "print('bad', file=sys.stderr); sys.exit(2)\n"
            ),
            "ansi_leak": (
                "import sys\nif '--help' in sys.argv: print('\\x1b[31mUsage: leak\\x1b[0m'); sys.exit(0)\n"
                "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nsys.exit(2)\n"
            ),
            "pty_ansi_leak": (
                "import sys\nif '--help' in sys.argv:\n"
                "    print('\\x1b[31mUsage: pty\\x1b[0m' if sys.stdout.isatty() else 'Usage: pty')\n"
                "    sys.exit(0)\nif '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nsys.exit(2)\n"
            ),
            "traceback": (
                "import sys\nif '--help' in sys.argv: print('Usage: tb'); sys.exit(0)\n"
                "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nraise RuntimeError('crash')\n"
            ),
        }
        return scripts.get(
            mode,
            "import sys\nif '--help' in sys.argv: print('Usage: segv'); sys.exit(0)\n"
            "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\nsys.exit(139)\n",
        )

    def create_or_replace(self, name: str, mode: str) -> None:
        path = self.workspace_dir / name
        if path.is_symlink() or path.exists():
            path.unlink()
        if mode == "broken_symlink":
            path.symlink_to(self.workspace_dir / f"missing-{name}")
            self.targets[name] = (mode, False)
            return
        make_script(self.workspace_dir, name, self._script_for_mode(mode), executable=True)
        self.targets[name] = (mode, True)

    def toggle_executable(self, name: str) -> None:
        if name not in self.targets:
            return
        mode, is_exec = self.targets[name]
        if mode == "broken_symlink":
            return
        new_exec = not is_exec
        os.chmod(self.workspace_dir / name, stat.S_IRUSR | stat.S_IWUSR | (stat.S_IXUSR if new_exec else 0))
        self.targets[name] = (mode, new_exec)

    def expected_verdict(self, selected: Sequence[str], strict: bool) -> str:
        has_warn = False
        for name in selected:
            mode, is_exec = self.targets[name]
            if not is_exec or mode in ("broken_symlink", "ansi_leak", "pty_ansi_leak", "traceback", "sigsegv_139"):
                return "FAIL"
            if mode == "no_version":
                has_warn = True
        if has_warn:
            return "FAIL" if strict else "WARN"
        return "PASS"

    def snapshot_tree(self) -> list[tuple[str, int, int]]:
        entries: list[tuple[str, int, int]] = []
        for root in (self.workspace_dir, self.fake_home):
            for entry in sorted(root.rglob("*")):
                lstat_result = os.lstat(entry)
                entries.append((str(entry), lstat_result.st_mode, lstat_result.st_size))
        return entries

    def verify_audit(self, tester: unittest.TestCase, selected: Sequence[str], strict: bool, output_json: bool) -> None:
        before_snapshot = self.snapshot_tree()
        cli_args = [str(self.workspace_dir / name) for name in selected]
        if strict:
            cli_args.append("--strict")
        if output_json:
            cli_args.append("--json")
        completed = run_tool(CLI_AUDIT_SCRIPT, cli_args, env_override={"HOME": str(self.fake_home), **self.color_env})
        expected = self.expected_verdict(selected, strict)
        tester.assertEqual(completed.returncode, 1 if expected == "FAIL" else 0, msg=completed.stdout + completed.stderr)
        tester.assertEqual(before_snapshot, self.snapshot_tree())
        if self.color_env.get("NO_COLOR"):
            tester.assertEqual(find_terminal_escapes(completed.stdout), [])
        if output_json:
            tester.assertEqual(json.loads(completed.stdout)["verdict"], expected)


class StatefulModelBasedTests(unittest.TestCase):
    """Stateful / Model-Based Testing via Hypothesis StateMachine + stdlib fallback."""

    def test_cli_workspace_state_machine_invariants(self) -> None:
        if HAS_HYPOTHESIS:
            self._run_hypothesis_state_machine()
        else:
            self._run_stdlib_state_machine()

    def _run_stdlib_state_machine(self) -> None:
        rng = random.Random(20261211)
        with tempfile.TemporaryDirectory() as temp_root:
            model = _CliWorkspaceModel(Path(temp_root) / "ws", Path(temp_root) / "home")
            model.workspace_dir.mkdir()
            model.fake_home.mkdir()
            names = ["alpha", "beta", "gamma"]
            for name in names:
                model.create_or_replace(name, rng.choice(model.MODES))
            for _ in range(18):
                action = rng.choice(("replace", "toggle", "env", "audit"))
                if action == "replace":
                    model.create_or_replace(rng.choice(names), rng.choice(model.MODES))
                elif action == "toggle":
                    model.toggle_executable(rng.choice(names))
                elif action == "env":
                    model.color_env = {"NO_COLOR": rng.choice(["1", ""]), "TERM": rng.choice(["dumb", "xterm-256color"])}
                else:
                    subset = rng.sample(names, k=rng.randint(1, len(names)))
                    model.verify_audit(self, subset, rng.choice([False, True]), rng.choice([False, True]))

    def _run_hypothesis_state_machine(self) -> None:
        tester = self

        class CliWorkspaceStateMachine(RuleBasedStateMachine):
            def __init__(self) -> None:
                super().__init__()
                self._temp_dir = tempfile.TemporaryDirectory()
                root = Path(self._temp_dir.name)
                (root / "ws").mkdir()
                (root / "home").mkdir()
                self.model = _CliWorkspaceModel(root / "ws", root / "home")
                self.model.create_or_replace("alpha", "compliant")

            def teardown(self) -> None:
                self._temp_dir.cleanup()

            @rule(name=hyp_strategies.sampled_from(["alpha", "beta"]), mode=hyp_strategies.sampled_from(_CliWorkspaceModel.MODES))
            def create_or_replace_target(self, name: str, mode: str) -> None:
                self.model.create_or_replace(name, mode)

            @rule(name=hyp_strategies.sampled_from(["alpha", "beta"]))
            def toggle_execute_bit(self, name: str) -> None:
                self.model.toggle_executable(name)

            @rule(no_color=hyp_strategies.sampled_from(["1", ""]), term=hyp_strategies.sampled_from(["dumb", "xterm-256color"]))
            def mutate_color_env(self, no_color: str, term: str) -> None:
                self.model.color_env = {"NO_COLOR": no_color, "TERM": term}

            @rule(strict=hyp_strategies.booleans(), output_json=hyp_strategies.booleans())
            def run_audit(self, strict: bool, output_json: bool) -> None:
                self.model.verify_audit(tester, sorted(self.model.targets.keys()), strict=strict, output_json=output_json)

            @invariant()
            def workspace_targets_consistent(self) -> None:
                for name in self.model.targets:
                    path = self.model.workspace_dir / name
                    tester.assertTrue(path.exists() or path.is_symlink())

        run_state_machine_as_test(
            CliWorkspaceStateMachine,
            settings=hyp_settings(database=None, max_examples=8, stateful_step_count=6, deadline=None),
        )


class MetamorphicTestingTests(unittest.TestCase):
    """Metamorphic relations MR1~MR7 and MT-1/MT-2 across cli-audit and arch-fitness."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.good = make_script(
            self.root,
            "good-tool",
            "import sys\nif '--help' in sys.argv: print('Usage: good'); sys.exit(0)\n"
            "if '--version' in sys.argv: print('good 1.0.0'); sys.exit(0)\nsys.exit(2)\n",
        )
        self.warn = make_script(
            self.root,
            "warn-tool",
            "import sys\nif '--help' in sys.argv: print('Usage: warn'); sys.exit(0)\nsys.exit(2)\n",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_metamorphic_relations_mr1_through_mr7(self) -> None:
        relaxed = json.loads(run_tool(CLI_AUDIT_SCRIPT, [str(self.good), str(self.warn), "--json"]).stdout)
        strict = json.loads(run_tool(CLI_AUDIT_SCRIPT, [str(self.good), str(self.warn), "--strict", "--json"]).stdout)
        severity = {"PASS": 0, "WARN": 1, "FAIL": 2}
        self.assertGreaterEqual(severity[strict["verdict"]], severity[relaxed["verdict"]])

        single = json.loads(run_tool(CLI_AUDIT_SCRIPT, [str(self.good), "--json"]).stdout)
        doubled = json.loads(run_tool(CLI_AUDIT_SCRIPT, [str(self.good), str(self.good), "--json"]).stdout)
        self.assertEqual(doubled["verdict"], single["verdict"])
        self.assertEqual(doubled["summary"]["targets"], 2 * single["summary"]["targets"])
        self.assertEqual(doubled["summary"]["pass"], 2 * single["summary"]["pass"])

        path_env = {"PATH": f"{self.root}{os.pathsep}{os.environ.get('PATH', '')}"}
        abs_checks = json.loads(run_tool(CLI_AUDIT_SCRIPT, [str(self.good), "--json"]).stdout)["results"][0]["checks"][:4]
        rel_checks = json.loads(run_tool(CLI_AUDIT_SCRIPT, ["./good-tool", "--json"], cwd=self.root).stdout)["results"][0]["checks"][:4]
        bare_checks = json.loads(run_tool(CLI_AUDIT_SCRIPT, ["good-tool", "--json"], env_override=path_env).stdout)["results"][0]["checks"][:4]
        self.assertEqual(abs_checks, rel_checks)
        self.assertEqual(abs_checks, bare_checks)

        text_out = run_tool(CLI_AUDIT_SCRIPT, [str(self.good), str(self.warn)], env_override={"NO_COLOR": "1"}).stdout
        self.assertIn(f"Summary: {relaxed['verdict']}", text_out)

        self.assertEqual(
            run_tool(CLI_AUDIT_SCRIPT, [str(self.good), "--timeout", "1.0", "--json"]).stdout,
            run_tool(CLI_AUDIT_SCRIPT, [str(self.good), "--timeout", "4.0", "--json"]).stdout,
        )
        baseline_json = run_tool(CLI_AUDIT_SCRIPT, [str(self.good), "--json"], env_override={"NO_COLOR": None, "FORCE_COLOR": None}).stdout
        noisy_json = run_tool(
            CLI_AUDIT_SCRIPT,
            [str(self.good), "--json"],
            env_override={"FORCE_COLOR": "1", "CLICOLOR_FORCE": "1", "PYTHON_COLORS": "1", "COLORTERM": "truecolor", "NO_COLOR": ""},
        ).stdout
        self.assertEqual(baseline_json, noisy_json)
        self.assertEqual(
            run_tool(CLI_AUDIT_SCRIPT, [str(self.good), str(self.warn), "--jobs", "1", "--json"]).stdout,
            run_tool(CLI_AUDIT_SCRIPT, [str(self.good), str(self.warn), "--jobs", "4", "--json"]).stdout,
        )

    def test_metamorphic_mt1_comments_whitespace_and_mt2_nfc_nfd(self) -> None:
        source_a = "from __future__ import annotations\ndef sample(alpha: int) -> int:\n    if alpha > 0:\n        return alpha\n    return 0\n"
        source_b = "# comment\n\nfrom __future__ import annotations\n\ndef sample(alpha: int) -> int:\n    # inner\n    if alpha > 0:\n        return alpha\n    return 0\n"
        file_a = self.root / "mod_a.py"
        file_b = self.root / "mod_b.py"
        file_a.write_text(source_a, encoding="utf-8")
        file_b.write_text(source_b, encoding="utf-8")
        report_a = evaluate_architecture_fitness(self.root, [file_a])
        report_b = evaluate_architecture_fitness(self.root, [file_b])
        self.assertEqual((report_a.verdict, len(report_a.violations)), (report_b.verdict, len(report_b.violations)))

        nfc_path = make_script(
            self.root / "nfc",
            unicodedata.normalize("NFC", "한글도구"),
            "import sys\nif '--help' in sys.argv: print('사용법'); sys.exit(0)\nif '--version' in sys.argv: print('1.0'); sys.exit(0)\nsys.exit(2)\n",
        )
        nfd_path = make_script(
            self.root / "nfd",
            unicodedata.normalize("NFD", "한글도구"),
            "import sys\nif '--help' in sys.argv: print('사용법'); sys.exit(0)\nif '--version' in sys.argv: print('1.0'); sys.exit(0)\nsys.exit(2)\n",
        )
        nfc_json = json.loads(run_tool(CLI_AUDIT_SCRIPT, [str(nfc_path), "--strict", "--json"]).stdout)
        nfd_json = json.loads(run_tool(CLI_AUDIT_SCRIPT, [str(nfd_path), "--strict", "--json"]).stdout)
        self.assertEqual((nfc_json["verdict"], nfc_json["summary"]), (nfd_json["verdict"], nfd_json["summary"]))


class DifferentialTestingTests(unittest.TestCase):
    """Differential Testing across Python 3.9 vs 3.14 runtimes and clean-room ECMA-48 oracle."""

    def test_diff1_python39_vs_python314_cli_parity(self) -> None:
        if not SYSTEM_PY39.exists():
            self.skipTest("/usr/bin/python3 (Python 3.9) not present")
        with tempfile.TemporaryDirectory() as temp_dir:
            sample_cli = make_script(
                Path(temp_dir),
                "parity-cli",
                "import sys\nif '--help' in sys.argv: print('Usage: parity'); sys.exit(0)\n"
                "if '--version' in sys.argv: print('parity 1.0'); sys.exit(0)\nsys.exit(2)\n",
            )
            env_cases: list[dict[str, str | None]] = [
                {"NO_COLOR": "1", "TERM": "xterm-256color"},
                {"NO_COLOR": "", "TERM": "dumb"},
                {"NO_COLOR": "1", "PYTHON_COLORS": "1"},
            ]
            for env_case in env_cases:
                for cli_args in ([str(sample_cli), "--strict", "--json"], [str(sample_cli), "--color=never"], ["--version"]):
                    py314 = run_tool(CLI_AUDIT_SCRIPT, cli_args, env_override=env_case)
                    py39 = run_tool(CLI_AUDIT_SCRIPT, cli_args, python_exec=str(SYSTEM_PY39), env_override=env_case)
                    self.assertEqual((py314.returncode, py314.stdout, py314.stderr), (py39.returncode, py39.stdout, py39.stderr))

            fit314 = run_tool(ARCH_FITNESS_SCRIPT, ["cli_audit", "--json"], cwd=REPO_ROOT)
            fit39 = run_tool(ARCH_FITNESS_SCRIPT, ["cli_audit", "--json"], python_exec=str(SYSTEM_PY39), cwd=REPO_ROOT)
            self.assertEqual((fit314.returncode, fit314.stdout), (fit39.returncode, fit39.stdout))

    def test_diff2_cleanroom_ecma48_oracle_vs_sanitize(self) -> None:
        vectors = [
            "plain text",
            "\x1b[31mRED\x1b[0m",
            "\x1b[38:2::255:0:0mCOLON\x1b[0m",
            "\x9b32mC1_CSI\x9b0m",
            "\x1b]8;;https://example.test\x07LINK\x1b]8;;\x07",
            "\x1b]0;TITLE\x1b\\AFTER",
            "\x9d0;C1_OSC\x9cEND",
            "\x1bPignored\x1b\\BODY",
            "\x1b(0LINE\x1b(B",
            "\x1b]0;UNTERMINATED\nNEXT",
            "\x1bPfoo\nUsage: important\x1b\\",
            "\x1b]0;title\nUsage: important\x07",
            "\x1b[1@ok",
            "\x1b  0ok",
            "\x1b0A",
            "\x1bcRESET",
            "\x1b7\x1b8SAVED",
            "\x1b=\x1b>KEYPAD",
            "\x1b_Gf=24;HIDDEN_APC\x1b\\Usage: apc",
            "\x1b^PM_SECRET\x1b\\Usage: pm",
            "\x1bXSOS_SECRET\x1b\\Usage: sos",
            "\x9fGf=24;KITTY\x9cAFTER",
            "\x9ePM\x9cAFTER",
            "\x98SOS\x9cAFTER",
            "\x8dREVERSE_INDEX",
            "\x1b[31\x00mC0_IN_CSI\x1b[0\x00m",
            "\x1b\x1b[31mcUsage: forged-ris",
            "\x1b]0;title\x1b",
            "\x1b]0;title",
            "\x1bPpayload",
            "\x9d0;d\x07AFTER",
            "\x90raw\x9cAFTER",
        ]
        for vector in vectors:
            self.assertEqual(strip_terminal_escapes(vector), cleanroom_strip_ecma48(vector), msg=f"Oracle mismatch on {vector!r}")


class CombinatorialPairwiseTests(unittest.TestCase):
    """2-way Pairwise covering arrays over CLI flags, env, and paths (NIST SP 800-142)."""

    def test_pairwise_matrix1_color_env_and_cli_flags(self) -> None:
        factors: dict[str, Sequence[Any]] = {
            "NO_COLOR": (None, "", "0", "1"),
            "FORCE_COLOR": (None, "", "0", "1"),
            "TERM": (None, "dumb", "xterm-256color"),
            "PYTHON_COLORS": (None, "0", "1"),
            "color_flag": ("auto", "always", "never"),
            "is_tty": (False, True),
            "output_json": (False, True),
            "strict": (False, True),
        }
        rows = generate_pairwise_covering_array(factors)
        self.assertGreaterEqual(len(rows), 16)
        self.assertLessEqual(len(rows), 45)
        sample_report = build_audit_report(
            [TargetReport("demo", "/bin/demo", "WARN", (CheckResult("CLI-02", "SHOULD", "WARN", "no version"),))],
            strict=False,
        )
        for row in rows:
            env = {k: v for k, v in ((n, row[n]) for n in ("NO_COLOR", "FORCE_COLOR", "TERM", "PYTHON_COLORS")) if v is not None}
            color_enabled = TerminalColorPolicy.should_colorize(
                ColorPreference(row["color_flag"]),
                env=env,
                stream=DummyStream(row["is_tty"]),
            )
            strict_report = build_audit_report(sample_report.results, strict=row["strict"])
            if row["output_json"]:
                rendered_json = JsonReportRenderer().render(strict_report)
                self.assertEqual(find_terminal_escapes(rendered_json), [])
                self.assertEqual(json.loads(rendered_json)["verdict"], "FAIL" if row["strict"] else "WARN")
            else:
                rendered_text = TextReportRenderer().render(strict_report, color_enabled=color_enabled)
                if not color_enabled:
                    self.assertEqual(find_terminal_escapes(rendered_text), [])
            if row["color_flag"] == "never":
                self.assertFalse(color_enabled)
            elif row["color_flag"] == "always":
                self.assertTrue(color_enabled)
            elif row["NO_COLOR"]:
                self.assertFalse(color_enabled)

    def test_pairwise_matrix2_paths_payloads_and_exit_modes(self) -> None:
        factors: dict[str, Sequence[Any]] = {
            "path_kind": ("normal", "symlink_multicall", "unicode_space", "ansi_filename"),
            "payload": ("clean", "raw_c1_9b", "osc_hyperlink", "nested_esc"),
            "exit_mode": (2, 64, 139, 0),
        }
        rows = generate_pairwise_covering_array(factors)
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            for index, row in enumerate(rows):
                payload_code = {
                    "clean": "print('Usage: ok')",
                    "raw_c1_9b": "sys.stdout.buffer.write(b'\\x9b31mUsage: c1\\x9b0m\\n')",
                    "osc_hyperlink": "print('\\x1b]8;;https://example.test\\x07Usage: osc\\x1b]8;;\\x07')",
                    "nested_esc": "print('\\x1b[\\x1b[31m31mUsage: nest')",
                }[row["payload"]]
                body = (
                    "import sys\n"
                    f"if '--help' in sys.argv: {payload_code}; sys.exit(0)\n"
                    "if '--version' in sys.argv: print('1.0.0'); sys.exit(0)\n"
                    f"sys.exit({row['exit_mode']})\n"
                )
                if row["path_kind"] == "symlink_multicall":
                    real_bin = make_script(root, f"real-{index}", body)
                    target_path = root / f"alias-{index}"
                    target_path.symlink_to(real_bin)
                else:
                    target_map = {
                        "normal": f"tool-{index}",
                        "unicode_space": f"한글 폴더/tool {index}",
                        "ansi_filename": f"ansi\x1b[31m-{index}",
                    }
                    target_path = make_script(root, target_map[row["path_kind"]], body)
                completed = run_tool(CLI_AUDIT_SCRIPT, [str(target_path), "--json"], env_override={"NO_COLOR": "1"})
                self.assertNotIn("Traceback", completed.stderr)
                statuses = {item["rule_id"]: item["status"] for item in json.loads(completed.stdout)["results"][0]["checks"]}
                if row["payload"] != "clean":
                    self.assertEqual(statuses["CLI-03"], "FAIL", msg=row)
                self.assertEqual(statuses["CLI-04"], "FAIL" if row["exit_mode"] in (0, 139) else "PASS", msg=row)


if __name__ == "__main__":
    unittest.main()
