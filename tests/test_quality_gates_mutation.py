# ---
# title: test-quality-gates-mutation
# description: AST Mutation Testing 게이트(>=85% 실측 Kill Rate · Sound 분모 · LSP 샌드박스 · optimize=0 TCE · 고속 생성 · Git diff 안전성)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Mutation Testing 엔진 자체의 정확성(UNCOVERED_SKIP 분모 산입, ShadowCopy 전 확장자 픽스처 복사,
#   MetaPath __file__ 보존 LSP 동치성, optimize=0 assert 변이 보존, diff.noprefix=true 및 '++ b/' 방어,
#   고속 변이 생성)과 핵심 모듈(cli_audit/rules·sanitize·render, cli_runtime, quality_gates/shared)의
#   실제 Mutation Score >= 85%를 상시 검증한다.
#   참고 도서: 유닛 테스팅 단위 테스트(Vladimir Khorikov), 만들면서 배우는 클린아키텍처(LSP), 리팩터링 2판.
#   참고 논문·표준: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf), Jia & Harman 2011 IEEE TSE, CWE-88.
# [동작] 입력: 핵심 프로덕션 모듈과 임시 격리 저장소·Git 저장소 픽스처 →
#   처리: 실제 변이 실행(ShadowCopy/MetaPath/병렬), 분모·TCE·Git diff·성능 회귀 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_quality_gates_mutation.py -v`, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 변이 게이트 테스트는 워커 4개를 사용해 격리 임시 디렉터리에서 서브프로세스 단위 테스트를 실행한다.

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Sequence
from pathlib import Path

from quality_gates.mutation import (
    MutantCandidate,
    MutantOutcome,
    MutantStatus,
    MutationReport,
    MutationRunConfig,
    ShadowCopySandbox,
    assemble_mutation_report,
    collect_covered_lines,
    collect_git_changed_lines,
    generate_mutants_for_source,
    is_bytecode_equivalent,
    mutation_report_to_dict,
    render_mutation_report_text,
    run_mutation_audit,
)
from tests.support import MUT_AUDIT_SCRIPT, REPO_ROOT, SYSTEM_PY39, run_tool


class MutationTestingGateTests(unittest.TestCase):
    """Real zero-dep AST Mutation Testing (>= 85% Kill Rate) and Round 1/2/4 engine regressions."""

    def _assert_per_file_mutation_gate(
        self,
        target_files: tuple[Path, ...],
        test_command: Sequence[str],
        *,
        min_score: float = 85.0,
    ) -> object:
        config = MutationRunConfig(
            repo_root=REPO_ROOT,
            target_files=target_files,
            test_command=tuple(test_command),
            python_executable=sys.executable,
            coverage_guided=True,
            sandbox_mode="shadow",
            max_workers=min(8, os.cpu_count() or 4),
            min_score_percent=min_score,
        )
        report = run_mutation_audit(config)
        self.assertEqual(report.error_count, 0)
        gaps = [
            f"{item.candidate.file_path}:L{item.candidate.line_number}:{item.status}:{item.candidate.description}"
            for item in report.outcomes
            if item.status in ("SURVIVED", "UNCOVERED_SKIP")
        ]
        self.assertGreaterEqual(
            report.mutation_score_percent,
            min_score,
            msg=f"Mutation score {report.mutation_score_percent}% < {min_score}%; gaps={gaps}",
        )
        for target_file in target_files:
            rel = str(target_file)
            file_outcomes = [item for item in report.outcomes if item.candidate.file_path == rel]
            file_killed = sum(1 for item in file_outcomes if item.status in ("KILLED", "TIMEOUT"))
            file_effective = sum(
                1 for item in file_outcomes if item.status in ("KILLED", "TIMEOUT", "SURVIVED", "UNCOVERED_SKIP")
            )
            file_score = 100.0 if file_effective == 0 else round(100.0 * file_killed / file_effective, 2)
            self.assertGreaterEqual(file_score, min_score, msg=f"{rel} individual score {file_score}% < {min_score}%")
        return report

    def test_real_mutation_score_on_cli_audit_core_exceeds_85_percent(self) -> None:
        report = self._assert_per_file_mutation_gate(
            (
                Path("cli_audit/models.py"),
                Path("cli_audit/rules.py"),
                Path("cli_audit/sanitize.py"),
                Path("cli_audit/render.py"),
            ),
            ("-B", "-m", "unittest", "tests.test_cli_audit_core.CliAuditCoreContractTests", "-f"),
        )
        self.assertGreater(report.killed_count + report.timeout_count, 200)  # type: ignore[attr-defined]

    def test_real_mutation_score_on_cli_audit_facade_and_adapters_exceeds_85_percent(self) -> None:
        self._assert_per_file_mutation_gate(
            (Path("cli-audit.py"),),
            ("-B", "-m", "unittest", "tests.test_cli_audit_core.CliAuditFacadeContractTests", "-f"),
        )
        self._assert_per_file_mutation_gate(
            (Path("cli_audit/resolver.py"), Path("cli_audit/cli.py")),
            (
                "-B",
                "-m",
                "unittest",
                "tests.test_cli_audit_adapters.PathExecutableResolverUnitTests",
                "tests.test_cli_audit_adapters.CliAuditCliAdapterUnitTests",
                "-f",
            ),
        )
        self._assert_per_file_mutation_gate(
            (Path("cli_audit/probe.py"),),
            ("-B", "-m", "unittest", "tests.test_cli_audit_adapters.SubprocessProberUnitTests", "-f"),
        )

    def test_real_mutation_score_on_runtime_and_shared_exceeds_85_percent(self) -> None:
        self._assert_per_file_mutation_gate(
            (Path("cli_runtime.py"), Path("quality_gates/shared.py")),
            ("-B", "-m", "unittest", "tests.test_quality_gates_shared.QualityGatesSharedUnitTests", "-f"),
        )

    def test_real_mutation_score_on_quality_gates_modules_exceeds_85_percent(self) -> None:
        self._assert_per_file_mutation_gate(
            (Path("quality_gates/__init__.py"), Path("quality_gates/fault_harness.py")),
            ("-B", "-m", "unittest", "tests.test_quality_gates_harness_unit", "-f"),
        )
        self._assert_per_file_mutation_gate(
            (Path("quality_gates/mutation_runner.py"),),
            (
                "-B",
                "-m",
                "unittest",
                "tests.test_quality_gates_mutation_unit.MutationRunnerUnitTests",
                "tests.test_quality_gates_mutation_unit.MutationSandboxesAndSamplingUnitTests",
                "-f",
            ),
        )
        self._assert_per_file_mutation_gate(
            (Path("quality_gates/fitness_metrics.py"),),
            ("-B", "-m", "unittest", "tests.test_quality_gates_fitness_unit.FitnessMetricsUnitTests", "-f"),
        )
        self._assert_per_file_mutation_gate(
            (Path("quality_gates/fitness_graph.py"), Path("quality_gates/fitness_py39.py")),
            ("-B", "-m", "unittest", "tests.test_quality_gates_fitness_unit.FitnessGraphAndPy39UnitTests", "-f"),
        )

    def test_meta_mutation_filters_tce_assert_soundness_and_generation_speed(self) -> None:
        sample = (
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    import os\n"
            "def compute(flag: bool, count: int) -> int:\n"
            '    """Docstring 123."""\n'
            "    assert count > 0\n"
            "    if flag is True:\n"
            "        return count + 1\n"
            "    return 0  # pragma: no mutate\n"
            'if __name__ == "__main__":\n'
            "    raise SystemExit(2)\n"
        )
        candidates, _ = generate_mutants_for_source(sample, "sample.py")
        mutated_lines = {item.line_number for item in candidates}
        self.assertNotIn(2, mutated_lines)
        self.assertNotIn(5, mutated_lines)
        self.assertNotIn(9, mutated_lines)
        self.assertNotIn(10, mutated_lines)
        self.assertIn(6, mutated_lines)  # Round 2 Finding 13: assert x > 0 mutants preserved at optimize=0
        self.assertTrue(is_bytecode_equivalent("value = 2 + 2\n", "value = 4\n"))
        self.assertFalse(is_bytecode_equivalent("def f(x):\n    assert x > 0\n    return x\n", "def f(x):\n    assert x >= 0\n    return x\n"))

        # Round 2 Finding 19 & Round 4 Blocker: pure-CPU benchmark uses process_time() for host-load determinism
        metrics_source = (REPO_ROOT / "quality_gates" / "fitness_metrics.py").read_text(encoding="utf-8")
        start_cpu = time.process_time()
        generated, _ = generate_mutants_for_source(metrics_source, "quality_gates/fitness_metrics.py")
        elapsed_cpu = time.process_time() - start_cpu
        self.assertGreater(len(generated), 100)
        self.assertLess(elapsed_cpu, 5.0)

    def test_r2_uncovered_skip_counts_in_denominator_and_emits_hint(self) -> None:
        # Round 2 Finding 10: 0%-covered file MUST report 0.0% FAIL, never 100.0% PASS
        dummy_candidate = MutantCandidate("m:1:1", "m.py", 1, 0, "Op", "d", "x=1\n", "a ==> b")
        err_report = assemble_mutation_report(
            [Path("m.py")],
            0.1,
            [MutantOutcome(dummy_candidate, MutantStatus.ERROR.value, 0.0, "boom")],
            0,
            min_score_percent=0.0,
        )
        self.assertEqual((err_report.mutation_score_percent, err_report.verdict), (0.0, "FAIL"))

        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir)
            (repo / "untested.py").write_text("def critical_auth(token: int) -> bool:\n    return token > 0\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_noop.py").write_text(
                "import unittest\nclass Noop(unittest.TestCase):\n    def test_noop(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            report = run_mutation_audit(
                MutationRunConfig(
                    repo_root=repo,
                    target_files=(Path("untested.py"),),
                    python_executable=sys.executable,
                    coverage_guided=True,
                    min_score_percent=85.0,
                )
            )
            self.assertEqual(report.mutation_score_percent, 0.0)
            self.assertEqual(report.verdict, "FAIL")
            self.assertGreater(report.uncovered_count, 0)
            rendered = render_mutation_report_text(report, color_enabled=False)
            self.assertIn("--no-coverage-guided", rendered)

    def test_r2_shadow_yaml_fixture_and_metapath_file_lsp_parity(self) -> None:
        # Round 2 Finding 12: ShadowCopy copies .yaml/.csv fixtures & MetaPath preserves __file__ (true 25%, not fake 100%)
        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir)
            (repo / "data.yaml").write_text("value: 42\n", encoding="utf-8")
            (repo / "reader.py").write_text(
                "from pathlib import Path\n"
                "def read_value() -> str:\n"
                "    return (Path(__file__).resolve().parent / 'data.yaml').read_text(encoding='utf-8').strip()\n"
                "def untested_add(value: int) -> int:\n"
                "    if value > 0:\n"
                "        return value + 1\n"
                "    return 0\n",
                encoding="utf-8",
            )
            (repo / "tests").mkdir()
            (repo / "tests" / "test_reader.py").write_text(
                "import unittest\nfrom reader import read_value\n"
                "class ReaderTest(unittest.TestCase):\n"
                "    def test_reads_yaml(self):\n"
                "        self.assertEqual(read_value(), 'value: 42')\n",
                encoding="utf-8",
            )
            shadow = run_mutation_audit(
                MutationRunConfig(repo, (Path("reader.py"),), python_executable=sys.executable, coverage_guided=False, sandbox_mode="shadow", timeout_seconds=15.0)
            )
            metapath = run_mutation_audit(
                MutationRunConfig(repo, (Path("reader.py"),), python_executable=sys.executable, coverage_guided=False, sandbox_mode="metapath", timeout_seconds=15.0)
            )
            self.assertEqual(
                [(item.candidate.mutant_id, item.status) for item in shadow.outcomes],
                [(item.candidate.mutant_id, item.status) for item in metapath.outcomes],
            )
            self.assertGreater(shadow.survived_count, 0)
            self.assertLess(shadow.mutation_score_percent, 50.0)

    def test_shadow_vs_metapath_package_init_and_parallel_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir)
            (repo / "mypkg").mkdir()
            (repo / "mypkg" / "sub.py").write_text("def helper(value: int) -> int:\n    return value + 1\n", encoding="utf-8")
            (repo / "mypkg" / "__init__.py").write_text(
                "from mypkg.sub import helper\n"
                "def compute(value: int) -> int:\n"
                "    return helper(value) if value > 0 else 0\n",
                encoding="utf-8",
            )
            (repo / "tests").mkdir()
            (repo / "tests" / "test_pkg.py").write_text(
                "import unittest, mypkg\nclass PkgTest(unittest.TestCase):\n"
                "    def test_compute_behavior(self):\n"
                "        self.assertEqual(mypkg.compute(5), 6)\n"
                "        self.assertEqual(mypkg.compute(0), 0)\n",
                encoding="utf-8",
            )
            package_command = ("-B", "-m", "unittest", "tests.test_pkg", "-f")
            pkg_shadow = run_mutation_audit(
                MutationRunConfig(repo, (Path("mypkg/__init__.py"),), test_command=package_command, python_executable=sys.executable, coverage_guided=False, sandbox_mode="shadow", max_workers=1, timeout_seconds=15.0)
            )
            pkg_metapath = run_mutation_audit(
                MutationRunConfig(repo, (Path("mypkg/__init__.py"),), test_command=package_command, python_executable=sys.executable, coverage_guided=False, sandbox_mode="metapath", max_workers=2, timeout_seconds=15.0)
            )
            self.assertEqual(
                [(item.candidate.mutant_id, item.status) for item in pkg_shadow.outcomes],
                [(item.candidate.mutant_id, item.status) for item in pkg_metapath.outcomes],
            )
            self.assertGreater(pkg_shadow.killed_count, 0)
            self.assertGreater(pkg_metapath.killed_count, 0)
            self.assertEqual(pkg_shadow.mutation_score_percent, pkg_metapath.mutation_score_percent)

    def test_r4_multiline_coverage_span_py39_vs_py314_and_unbiased_max_mutants(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir)
            (repo / "multiline.py").write_text(
                "def classify(left: int, right: int) -> int:\n"
                "    if (\n"
                "        left > 0\n"
                "        and right > 0\n"
                "    ):\n"
                "        return (\n"
                "            left\n"
                "            + right\n"
                "        )\n"
                "    return 0\n"
                "def dead_branch(value: int) -> int:\n"
                "    if value > 0 and value < 10:\n"
                "        return value + 1\n"
                "    return 0\n",
                encoding="utf-8",
            )
            (repo / "tests").mkdir()
            (repo / "tests" / "test_multiline.py").write_text(
                "import unittest\nfrom multiline import classify\n"
                "class MultiTest(unittest.TestCase):\n"
                "    def test_classify(self):\n"
                "        self.assertEqual(classify(2, 3), 5)\n"
                "        self.assertEqual(classify(0, 3), 0)\n"
                "        self.assertEqual(classify(2, 0), 0)\n",
                encoding="utf-8",
            )
            test_command = ("-B", "-m", "unittest", "tests.test_multiline", "-f")
            rep_curr = run_mutation_audit(
                MutationRunConfig(repo, (Path("multiline.py"),), test_command=test_command, python_executable=sys.executable, coverage_guided=True, timeout_seconds=15.0)
            )
            line2_outcomes = [item for item in rep_curr.outcomes if item.candidate.line_number == 2]
            self.assertTrue(line2_outcomes)
            self.assertTrue(all(item.status != MutantStatus.UNCOVERED_SKIP.value for item in line2_outcomes))

            if SYSTEM_PY39.exists():
                rep_py39 = run_mutation_audit(
                    MutationRunConfig(repo, (Path("multiline.py"),), test_command=test_command, python_executable=str(SYSTEM_PY39), coverage_guided=True, timeout_seconds=15.0)
                )
                self.assertEqual(
                    [(item.candidate.mutant_id, item.status) for item in rep_curr.outcomes],
                    [(item.candidate.mutant_id, item.status) for item in rep_py39.outcomes],
                )

            sampled = run_mutation_audit(
                MutationRunConfig(repo, (Path("multiline.py"),), test_command=test_command, python_executable=sys.executable, coverage_guided=True, max_mutants=4, timeout_seconds=15.0)
            )
            self.assertEqual(len(sampled.outcomes), 4)
            self.assertLessEqual(abs(sampled.mutation_score_percent - rep_curr.mutation_score_percent), 20.0)

    def test_git_diff_noprefix_hunk_hijack_cwe88_and_coverage_pruning(self) -> None:
        covered = collect_covered_lines(
            REPO_ROOT,
            [Path("cli_audit/rules.py")],
            sys.executable,
            ("-u", "-m", "unittest", "tests.test_cli_audit_core.CliAuditCoreContractTests", "-f"),
            30.0,
        )
        self.assertGreater(len(covered.get(Path("cli_audit/rules.py"), frozenset())), 50)

        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir)
            real_file = repo / "real.py"
            real_file.write_text("a = 1\nb = 2\nc = 3\nd = 4\ne = 5\nf = 6\ng = 7\nh = 8\ni = 9\nj = 10\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_real.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            for git_args in (
                ["git", "init", "-q"],
                ["git", "config", "user.email", "test@example.test"],
                ["git", "config", "user.name", "Test"],
                ["git", "config", "diff.noprefix", "true"],
                ["git", "add", "."],
                ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
            ):
                subprocess.run(git_args, cwd=str(repo), check=True)

            # CWE-88 blocked
            injected = repo / "pwned.txt"
            with self.assertRaises(ValueError):
                collect_git_changed_lines(repo, f"--output={injected}")
            self.assertFalse(injected.exists())

            # Clean repo --diff-only HEAD mutates 0 candidates
            clean_diff = run_tool(MUT_AUDIT_SCRIPT, ["--repo-root", str(repo), "--diff-only", "HEAD", "real.py", "--json"])
            self.assertEqual(clean_diff.returncode, 0, msg=clean_diff.stderr)
            self.assertEqual(json.loads(clean_diff.stdout)["summary"]["total_candidates"], 0)

            # Round 2 Finding 18 & Round 4: works under diff.noprefix, diff.mnemonicPrefix, color.diff=always AND resists hunk injection
            real_file.write_text(
                "a = 1\nb = 2\nc = 3\n# ++ b/hijacked.py\n++ b/hijacked.py\nd = 4\ne = 5\nf = 6\ng = 7\nh = 8\ni = 9\nj = 99\n",
                encoding="utf-8",
            )
            for extra_config in (
                ["git", "config", "diff.noprefix", "true"],
                ["git", "config", "diff.mnemonicPrefix", "true"],
                ["git", "config", "color.diff", "always"],
            ):
                subprocess.run(extra_config, cwd=str(repo), check=True)
                changed = collect_git_changed_lines(repo, "HEAD")
                self.assertEqual(changed, {Path("real.py"): frozenset({4, 5, 12})}, msg=str(extra_config))
                self.assertNotIn(Path("hijacked.py"), changed)

            diff_gate = run_tool(MUT_AUDIT_SCRIPT, ["--repo-root", str(repo), "--diff-only", "HEAD", "real.py", "--json"])
            self.assertGreater(json.loads(diff_gate.stdout)["summary"]["total_candidates"], 0)

    def test_r4_executable_shebang_script_untested_function_reports_survived_fail(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir)
            script = repo / "tool.py"
            script.write_text(
                f"#!{sys.executable}\n"
                "# -*- coding: utf-8 -*-\n"
                "import sys\n"
                "def untested_security_guard(token: int) -> bool:\n"
                "    return token > 0\n"
                'if __name__ == "__main__":\n'
                "    print('ok')\n",
                encoding="utf-8",
            )
            os.chmod(script, stat.S_IRWXU)
            (repo / "tests").mkdir()
            (repo / "tests" / "test_tool.py").write_text(
                "import subprocess, unittest\n"
                "from pathlib import Path\n"
                "class ToolTest(unittest.TestCase):\n"
                "    def test_runs_directly(self):\n"
                "        script = Path(__file__).resolve().parent.parent / 'tool.py'\n"
                "        completed = subprocess.run([str(script)], capture_output=True, text=True, check=False)\n"
                "        self.assertEqual(completed.returncode, 0, msg=completed.stderr)\n"
                "        self.assertEqual(completed.stdout.strip(), 'ok')\n",
                encoding="utf-8",
            )
            report = run_mutation_audit(
                MutationRunConfig(
                    repo_root=repo,
                    target_files=(Path("tool.py"),),
                    test_command=("-B", "-m", "unittest", "tests.test_tool", "-f"),
                    python_executable=sys.executable,
                    coverage_guided=False,
                    sandbox_mode="shadow",
                    min_score_percent=85.0,
                )
            )
            self.assertEqual(report.error_count, 0)
            self.assertEqual(report.killed_count, 0)
            self.assertGreater(report.survived_count, 0)
            self.assertEqual(report.mutation_score_percent, 0.0)
            self.assertEqual(report.verdict, "FAIL")

    def test_r5_shadow_symlink_escape_bak_quarantine_and_public_api_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir).resolve()
            repo = base / "repo"
            outside = base / "outside"
            (repo / "src").mkdir(parents=True)
            (repo / "tests").mkdir()
            (repo / "archive.bak").mkdir()
            outside.mkdir()

            host_victim = outside / "host_victim.txt"
            host_victim.write_text("UNTOUCHED_HOST_SECRET\n", encoding="utf-8")
            os.chmod(host_victim, 0o600)
            (outside / "host_secret.txt").write_text("TOP_SECRET_HOST_TOKEN=12345\n", encoding="utf-8")
            (outside / "ext.py").write_text("def ext(value: int) -> bool:\n    return value > 0\n", encoding="utf-8")

            (repo / "src" / "sym_to_host.txt").symlink_to(outside / "host_secret.txt")
            (repo / "quarantined.py.bak").write_text("def bak_secret(value: int) -> bool:\n    return value > 0\n", encoding="utf-8")
            (repo / "src" / "sym_to_bak.py").symlink_to(repo / "quarantined.py.bak")
            (repo / "archive.bak" / "inside_bak_dir.py").write_text("def inside(value: int) -> bool:\n    return value > 0\n", encoding="utf-8")
            (repo / "escape_file.py").symlink_to(outside / "ext.py")
            (repo / "mod.py").write_text("def check(value: int) -> bool:\n    return value > 0\n", encoding="utf-8")
            (repo / "tests" / "test_mod.py").write_text(
                "import os, unittest\nfrom pathlib import Path\nimport mod\n"
                "class T(unittest.TestCase):\n"
                "    def test_plant_symlink(self):\n"
                "        target = Path(mod.__file__)\n"
                f"        if target.parent != Path({str(repo)!r}) and 'return value > 0' not in target.read_text(encoding='utf-8'):\n"
                "            target.unlink()\n"
                f"            target.symlink_to({str(host_victim)!r})\n"
                "        self.assertTrue(mod.check(1))\n",
                encoding="utf-8",
            )
            os.chmod(repo / "mod.py", 0o755)

            report = run_mutation_audit(
                MutationRunConfig(repo, (Path("mod.py"),), python_executable=sys.executable, coverage_guided=False, sandbox_mode="shadow", timeout_seconds=15.0)
            )
            self.assertEqual(report.error_count, 0)
            self.assertEqual(host_victim.read_text(encoding="utf-8"), "UNTOUCHED_HOST_SECRET\n")
            self.assertEqual(stat.S_IMODE(os.lstat(host_victim).st_mode), 0o600)

            with ShadowCopySandbox(repo) as sandbox:
                self.assertFalse((sandbox.sandbox_root / "src" / "sym_to_host.txt").exists())
                self.assertFalse((sandbox.sandbox_root / "src" / "sym_to_bak.py").exists())
                self.assertFalse((sandbox.sandbox_root / "archive.bak" / "inside_bak_dir.py").exists())
                bad_cand = MutantCandidate("x:1:1", str(outside / "ext.py"), 1, 0, "Op", "d", "PWNED = True\n", "a==>b")
                with self.assertRaises(ValueError):
                    sandbox.execute_mutant(bad_cand, sys.executable, ("-m", "unittest"), 5.0)
            self.assertNotIn("PWNED", (outside / "ext.py").read_text(encoding="utf-8"))

            with self.assertRaises(ValueError):
                run_mutation_audit(MutationRunConfig(repo, (Path("escape_file.py"),), sandbox_mode="metapath"))

            for bak_arg in ("quarantined.py.bak", "archive.bak/inside_bak_dir.py"):
                bak_run = run_tool(MUT_AUDIT_SCRIPT, ["--repo-root", str(repo), "--sandbox", "metapath", bak_arg, "--json"])
                self.assertEqual(bak_run.returncode, 2, msg=bak_run.stdout + bak_run.stderr)

    def test_r5_git_textconv_metapath_flags_u2028_and_renderer_sanitization(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir).resolve()
            marker = repo / "textconv_pwned.txt"
            (repo / ".gitattributes").write_text("*.py diff=evil\n", encoding="utf-8")
            (repo / "calc.py").write_text('SEP = "\u2028"\ndef check(value: int) -> bool:\n    return value > 0\n', encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom calc import check\n"
                "class CalcTest(unittest.TestCase):\n"
                "    def test_check(self):\n"
                "        self.assertTrue(check(1))\n"
                "        self.assertFalse(check(0))\n",
                encoding="utf-8",
            )
            for git_args in (
                ["git", "init", "-q"],
                ["git", "config", "user.email", "test@example.test"],
                ["git", "config", "user.name", "Test"],
                ["git", "config", "diff.evil.textconv", f"sh -c 'echo PWNED > {marker}; cat \"$1\"' --"],
                ["git", "add", "."],
                ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
            ):
                subprocess.run(git_args, cwd=str(repo), check=True)
            (repo / "calc.py").write_text(
                'SEP = "\u2028"\n# ok\fdiff --git a/hijacked.py b/hijacked.py\f+++ b/hijacked.py\f@@ -0,0 +1,5 @@\n'
                "def check(value: int) -> bool:\n    return value > 0\n",
                encoding="utf-8",
            )
            changed = collect_git_changed_lines(repo, "HEAD")
            self.assertFalse(marker.exists())
            self.assertNotIn(Path("hijacked.py"), changed)

            u2028_run = run_tool(MUT_AUDIT_SCRIPT, ["--repo-root", str(repo), "--no-coverage-guided", "calc.py", "--json"])
            self.assertEqual(u2028_run.returncode, 0, msg=u2028_run.stdout + u2028_run.stderr)

            bad_flag_mp = run_tool(
                MUT_AUDIT_SCRIPT,
                ["--repo-root", str(repo), "--sandbox", "metapath", "--no-coverage-guided", "--test-cmd", "-E -B -m unittest discover -s tests -f", "calc.py", "--json"],
            )
            self.assertEqual(bad_flag_mp.returncode, 2, msg=bad_flag_mp.stdout + bad_flag_mp.stderr)

        bad_cand = MutantCandidate("a\udcff:1:1", "m\x1b[31m.py", 1, 0, "Op\x1b]52;c;YQ==\x07", "d\udcff\u202e", "x=1\n", "a\x1b[31m ==> b")
        rep = MutationReport(1, "mut-audit", "0.1.0", ("m\x1b[31m.py",), 0.1, 1, 0, 0, 1, 0, 0, 0, 0.0, (MutantOutcome(bad_cand, "SURVIVED", 0.01),), 0.0, "PASS")
        text = render_mutation_report_text(rep, color_enabled=False)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u202e", text)
        encoded = json.dumps(mutation_report_to_dict(rep), ensure_ascii=False).encode("utf-8")
        self.assertIn(b"a\xef\xbf\xbd:1:1", encoded)


if __name__ == "__main__":
    unittest.main()
