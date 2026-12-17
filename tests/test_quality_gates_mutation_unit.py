# ---
# title: test-quality-gates-mutation-unit
# description: 변이 엔진 하위 모듈(models · render · coverage · operators · git · sandboxes) 고살상률 직접 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] quality_gates/mutation_{models,render,coverage,operators,git,sandboxes}.py가 29%~57% 변이 점수에 머물러
#   TCE 무력화, optimize=1 회귀, bool 경계 배제 누락, 헝크 카운팅·스푸핑 방어 훼손, 10MiB/제외/.venv/PYTHONPATH 가드
#   삭제가 미탐되었다. 고속 인프로세스 직접 단위 테스트로 전 모듈 >= 85% Mutation Score를 달성한다.
#   참고 도서: 유닛 테스팅 단위 테스트(Vladimir Khorikov), 레거시코드활용전략(Michael Feathers — Characterization Tests).
#   참고 논문·표준: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf),
#   PEP 626, ISO/IEC/IEEE 29119-4:2021, ISTQB CTFL v4.0.1, CWE-88.
# [동작] 입력: 변이 후보/결과 값 객체, 합성 AST 소스, unified diff 문자열, 격리 임시 디렉터리 →
#   처리: 6개 하위 변이 엔진 모듈의 모든 분기·경계·에러 경로를 직접 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_quality_gates_mutation_unit.py -v`, `tests/test_quality_gates_mutation.py`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 실제 Git 서브프로세스 및 Shadow/MetaPath 병렬 통합 테스트는 tests/test_quality_gates_mutation.py에서 함께 검증한다.

from __future__ import annotations

import ast
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from quality_gates import (
    mutation_coverage,
    mutation_git,
    mutation_models,
    mutation_operators,
    mutation_render,
    mutation_runner,
    mutation_sandboxes,
)
from quality_gates.shared import ProcessExecutionResult
from tests.support import ReadOnlyCancelToken


class MutationModelsAndRenderUnitTests(unittest.TestCase):
    """High-kill-rate direct unit tests for mutation_models.py and mutation_render.py."""

    def test_assemble_mutation_report_counts_verdicts_and_span_intersection(self) -> None:
        cand_a = mutation_models.MutantCandidate("m:1:1", "m.py", 1, 0, "Op", "d1", "x=1\n", "a ==> b")
        cand_span = mutation_models.MutantCandidate("m:10:2", "m.py", 10, 0, "Op", "d2", "x=2\n", "c ==> d", end_line_number=12)
        self.assertTrue(mutation_models.candidate_intersects_lines(cand_a, frozenset({1})))
        self.assertFalse(mutation_models.candidate_intersects_lines(cand_a, frozenset({2})))
        self.assertTrue(mutation_models.candidate_intersects_lines(cand_span, frozenset({12})))
        self.assertFalse(mutation_models.candidate_intersects_lines(cand_span, frozenset({13})))
        self.assertFalse(mutation_models.candidate_intersects_lines(cand_span, frozenset({9})))

        self.assertEqual(mutation_models.MutationRunConfig(Path("."), (Path("m.py"),)).max_workers, 1)
        empty_pass = mutation_models.assemble_mutation_report([Path("m.py")], 0.1234, [], 3, min_score_percent=100.0)
        self.assertEqual((empty_pass.mutation_score_percent, empty_pass.verdict, empty_pass.total_candidates), (100.0, "PASS", 3))
        self.assertEqual(empty_pass.baseline_duration_seconds, 0.123)
        single_err_only = mutation_models.assemble_mutation_report(
            [Path("m.py")], 0.1, [mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.ERROR.value, 0.1)], 0
        )
        self.assertEqual((single_err_only.mutation_score_percent, single_err_only.verdict), (0.0, "FAIL"))
        third_rep = mutation_models.assemble_mutation_report(
            [Path("m.py")],
            0.1,
            [
                mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.KILLED.value, 0.1),
                mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.SURVIVED.value, 0.1),
                mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.SURVIVED.value, 0.1),
            ],
            0,
        )
        self.assertEqual(third_rep.mutation_score_percent, 33.33)

        outcomes = [
            mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.KILLED.value, 0.1),
            mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.TIMEOUT.value, 0.2),
            mutation_models.MutantOutcome(cand_span, mutation_models.MutantStatus.SURVIVED.value, 0.1),
            mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.UNCOVERED_SKIP.value, 0.0),
        ]
        exact_pass = mutation_models.assemble_mutation_report([Path("m.py")], 0.5, outcomes, 2, min_score_percent=50.0)
        self.assertEqual((exact_pass.killed_count, exact_pass.timeout_count, exact_pass.survived_count, exact_pass.uncovered_count), (1, 1, 1, 1))
        self.assertEqual((exact_pass.equivalent_count, exact_pass.total_candidates), (2, 6))
        self.assertEqual((exact_pass.mutation_score_percent, exact_pass.verdict), (50.0, "PASS"))

        below_fail = mutation_models.assemble_mutation_report([Path("m.py")], 0.5, outcomes, 0, min_score_percent=50.01)
        self.assertEqual(below_fail.verdict, "FAIL")

        error_fail = mutation_models.assemble_mutation_report(
            [Path("m.py")],
            0.5,
            [
                mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.KILLED.value, 0.1),
                mutation_models.MutantOutcome(cand_a, mutation_models.MutantStatus.ERROR.value, 0.1),
            ],
            0,
            min_score_percent=0.0,
        )
        self.assertEqual((error_fail.error_count, error_fail.verdict), (1, "FAIL"))

    def test_render_dict_color_thresholds_survivor_filtering_and_hints(self) -> None:
        cand_killed = mutation_models.MutantCandidate("m:1:1", "m.py", 1, 0, "Op", "killed_desc", "x=1\n", "a ==> b")
        cand_survived = mutation_models.MutantCandidate("m:2:2", "m.py", 2, 0, "Op", "surv_desc", "x=2\n", "c ==> d")
        outcomes = [
            mutation_models.MutantOutcome(cand_killed, mutation_models.MutantStatus.KILLED.value, 0.1),
            mutation_models.MutantOutcome(cand_survived, mutation_models.MutantStatus.SURVIVED.value, 0.1),
        ]
        report_high = mutation_models.assemble_mutation_report([Path("m.py")], 0.2, [outcomes[0]], 0)
        report_mid = mutation_models.assemble_mutation_report([Path("m.py")], 0.2, [outcomes[0]] * 7 + [outcomes[1]] * 3, 0)
        report_low = mutation_models.assemble_mutation_report([Path("m.py")], 0.2, outcomes, 0)
        report_uncovered = mutation_models.assemble_mutation_report(
            [Path("m.py")],
            0.2,
            [mutation_models.MutantOutcome(cand_killed, mutation_models.MutantStatus.UNCOVERED_SKIP.value, 0.0)],
            0,
        )

        payload = mutation_render.mutation_report_to_dict(report_low)
        self.assertEqual([item["mutant_id"] for item in payload["survivors"]], ["m:2:2"])  # type: ignore[index]
        self.assertIn("\x1b[32m100.00%\x1b[0m", mutation_render.render_mutation_report_text(report_high, color_enabled=True))
        self.assertIn("\x1b[33m70.00%\x1b[0m", mutation_render.render_mutation_report_text(report_mid, color_enabled=True))
        low_text = mutation_render.render_mutation_report_text(report_low, color_enabled=True)
        self.assertIn("\x1b[31m50.00%\x1b[0m", low_text)
        self.assertIn("surv_desc", low_text)
        self.assertNotIn("killed_desc", low_text)
        self.assertNotIn("--no-coverage-guided", low_text)

        report_boundary_85 = mutation_models.MutationReport(
            1, "mut-audit", "0.2.0", ("m.py",), 0.1, 1, 1, 0, 0, 0, 0, 0, 85.0, (), 0.0, "PASS"
        )
        self.assertIn("\x1b[32m85.00%\x1b[0m", mutation_render.render_mutation_report_text(report_boundary_85, color_enabled=True))
        self.assertIn("--no-coverage-guided", mutation_render.render_mutation_report_text(report_uncovered, color_enabled=False))
        report_zero = mutation_models.assemble_mutation_report([Path("m.py")], 0.1, [], 0)
        self.assertNotIn("--no-coverage-guided", mutation_render.render_mutation_report_text(report_zero, color_enabled=False))
        report_mixed = mutation_models.assemble_mutation_report(
            [Path("m.py")],
            0.1,
            [outcomes[0], mutation_models.MutantOutcome(cand_killed, mutation_models.MutantStatus.UNCOVERED_SKIP.value, 0.0)],
            0,
        )
        self.assertNotIn("--no-coverage-guided", mutation_render.render_mutation_report_text(report_mixed, color_enabled=False))


class MutationCoverageUnitTests(unittest.TestCase):
    """High-kill-rate unit tests for mutation_coverage.py flag parsing, optimize levels, and errors."""

    def test_split_python_test_command_and_extract_optimize_level(self) -> None:
        self.assertEqual(mutation_coverage.split_python_test_command([]), ([], []))
        self.assertEqual(
            mutation_coverage.split_python_test_command(["-B", "-u", "-W", "ignore", "-Xutf8", "-m", "unittest"]),
            (["-u", "-W", "ignore", "-Xutf8"], ["-m", "unittest"]),
        )
        self.assertEqual(
            mutation_coverage.split_python_test_command(["-O", "-c", "print(1)"]),
            (["-O"], ["-c", "print(1)"]),
        )
        self.assertEqual(
            mutation_coverage.split_python_test_command(["-W", "default", "run_tests.py", "--fast"]),
            (["-W", "default"], ["run_tests.py", "--fast"]),
        )
        self.assertEqual(mutation_coverage.split_python_test_command(["-X", "dev"]), (["-X", "dev"], []))
        self.assertEqual(mutation_coverage.split_python_test_command(["-We", "-m", "unittest"]), (["-We"], ["-m", "unittest"]))
        self.assertEqual(mutation_coverage.split_python_test_command(["-W"]), ([], ["-W"]))

        self.assertEqual(mutation_coverage.extract_optimize_level(["-B", "-m", "unittest"]), 0)
        self.assertEqual(mutation_coverage.extract_optimize_level(["-O", "-m", "unittest"]), 1)
        self.assertEqual(mutation_coverage.extract_optimize_level(["-OO", "-m", "unittest"]), 2)
        self.assertEqual(mutation_coverage.extract_optimize_level(["-OO", "-O", "-m", "unittest"]), 2)

    def test_collect_covered_lines_success_and_failure_branches(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            mod_file = root / "target.py"
            mod_file.write_text("def add(left: int, right: int) -> int:\n    return left + right\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                mutation_coverage.collect_covered_lines(root, [Path("target.py")], sys.executable, ["-B"], 5.0)

            covered = mutation_coverage.collect_covered_lines(
                root,
                [Path("target.py")],
                sys.executable,
                ["-B", "-c", "import target; assert target.add(1, 2) == 3"],
                10.0,
            )
            self.assertIn(2, covered[Path("target.py")])

            with mock.patch.object(
                mutation_coverage,
                "run_isolated_command",
                return_value=ProcessExecutionResult(exit_code=1, stdout="", stderr="E" * 350, timed_out=False, duration_seconds=0.01),
            ):
                with self.assertRaises(RuntimeError) as cov_err:
                    mutation_coverage.collect_covered_lines(root, [Path("target.py")], sys.executable, ["-m", "unittest"], 5.0)
                self.assertTrue(str(cov_err.exception).endswith("E" * 300))
                self.assertNotIn("E" * 301, str(cov_err.exception))
            with mock.patch.object(
                mutation_coverage,
                "run_isolated_command",
                return_value=ProcessExecutionResult(exit_code=0, stdout="", stderr="", timed_out=False, duration_seconds=0.01),
            ):
                with self.assertRaises(RuntimeError):
                    mutation_coverage.collect_covered_lines(root, [Path("target.py")], sys.executable, ["-m", "unittest"], 5.0)


class MutationGitParserUnitTests(unittest.TestCase):
    """High-kill-rate unit tests for mutation_git.py hunk state machine and error paths."""

    def test_parse_unified_diff_multifile_deletions_context_and_spoofing(self) -> None:
        self.assertEqual(mutation_git._parse_range_token("-7"), (7, 1))
        self.assertEqual(mutation_git._parse_range_token("+12,3"), (12, 3))
        self.assertIsNone(mutation_git._parse_hunk_header("@@ invalid @@"))
        self.assertIsNone(mutation_git._parse_hunk_header("@@ -1,2 @@"))
        self.assertIsNone(mutation_git._parse_hunk_header("@@ +1,2 @@"))
        self.assertEqual(mutation_git._parse_hunk_header("@@ -4,2 +8,3 @@"), (4, 2, 8, 3))

        diff_text = "\n".join(
            [
                "@@ -1,1 +1,1 @@",
                "diff --git a/deleted.py b/deleted.py",
                "--- a/deleted.py",
                "+++ /dev/null",
                "@@ -1,2 +0,0 @@",
                "-old1",
                "-old2",
                "diff --git a/real.py b/real.py",
                "--- a/real.py",
                "+++ b/real.py",
                "@@ -3 +4,2 @@",
                "-old_line",
                "+# +++ b/spoofed.py",
                "+++ b/hijacked.py",
                "@@ -10,1 +12,0 @@",
                "--- a/pure_del_spoof.py",
                "@@ -15,3 +17,3 @@",
                "-old_tail",
                "+new_tail",
                " context_a",
                " context_b",
                "diff --git a/pure_add.py b/pure_add.py",
                "--- a/pure_add.py",
                "+++ b/pure_add.py",
                "@@ -8,0 +9,1 @@",
                "+added_only",
                "diff --git a/second.py b/second.py",
                "--- a/second.py",
                "+++ b/second.py",
                "@@ -1 +1 @@",
                "-alpha",
                "+beta",
            ]
        )
        parsed = mutation_git._parse_unified_diff_lines(diff_text)
        self.assertEqual(
            parsed,
            {
                Path("real.py"): frozenset({4, 5, 17, 18, 19}),
                Path("pure_add.py"): frozenset({9}),
                Path("second.py"): frozenset({1}),
            },
        )
        spoof_in_pure_add = "diff --git a/p.py b/p.py\n+++ b/p.py\n@@ -1,0 +1,1 @@\n@@ -99 +99 @@\n"
        self.assertEqual(mutation_git._parse_unified_diff_lines(spoof_in_pure_add), {Path("p.py"): frozenset({1})})
        spoof_in_pure_del = "diff --git a/p.py b/p.py\n+++ b/p.py\n@@ -1,1 +1,0 @@\n@@ -99 +99 @@\n"
        self.assertEqual(mutation_git._parse_unified_diff_lines(spoof_in_pure_del), {Path("p.py"): frozenset()})
        hunk_state = mutation_git._DiffParserState(remaining_old=3, remaining_new=3)
        mutation_git._consume_hunk_body_line("+a", hunk_state)
        self.assertEqual((hunk_state.remaining_old, hunk_state.remaining_new), (3, 2))
        mutation_git._consume_hunk_body_line("-b", hunk_state)
        self.assertEqual((hunk_state.remaining_old, hunk_state.remaining_new), (2, 2))
        mutation_git._consume_hunk_body_line(" c", hunk_state)
        self.assertEqual((hunk_state.remaining_old, hunk_state.remaining_new), (1, 1))

    def test_git_ref_validation_and_command_error_branches(self) -> None:
        root = Path("/tmp")
        for bad_ref in ("", "-HEAD", "HEAD\x00bad"):
            with self.assertRaises(ValueError):
                mutation_git.collect_git_changed_lines(root, bad_ref)

        with mock.patch.object(
            mutation_git,
            "run_isolated_command",
            return_value=ProcessExecutionResult(exit_code=1, stdout="", stderr="", timed_out=False, duration_seconds=0.01, error="rev timeout"),
        ):
            with self.assertRaisesRegex(RuntimeError, "rev timeout"):
                mutation_git.collect_git_changed_lines(root, "NONEXISTENT_REF")

        with mock.patch.object(
            mutation_git,
            "run_isolated_command",
            return_value=ProcessExecutionResult(exit_code=0, stdout="   \n", stderr="", timed_out=False, duration_seconds=0.01),
        ):
            with self.assertRaises(RuntimeError):
                mutation_git.collect_git_changed_lines(root, "HEAD")

        with mock.patch.object(
            mutation_git,
            "run_isolated_command",
            side_effect=[
                ProcessExecutionResult(exit_code=0, stdout="deadbeef\nextra\n", stderr="", timed_out=False, duration_seconds=0.01),
                ProcessExecutionResult(exit_code=1, stdout="", stderr="", timed_out=False, duration_seconds=0.01, error="diff io err"),
            ],
        ) as fail_spy:
            with self.assertRaisesRegex(RuntimeError, "diff io err"):
                mutation_git.collect_git_changed_lines(root, "HEAD")
            self.assertIn("deadbeef", fail_spy.call_args_list[1].args[0])

        ok_diff = "diff --git a/ok.py b/ok.py\n+++ b/ok.py\n@@ -2 +2 @@\n-old\n+new\n"
        with mock.patch.object(
            mutation_git,
            "run_isolated_command",
            side_effect=[
                ProcessExecutionResult(exit_code=0, stdout="cafebabe\nignored\n", stderr="", timed_out=False, duration_seconds=0.01),
                ProcessExecutionResult(exit_code=0, stdout=ok_diff, stderr="", timed_out=False, duration_seconds=0.01),
            ],
        ) as ok_spy:
            changed = mutation_git.collect_git_changed_lines(root, "HEAD")
            self.assertEqual(changed, {Path("ok.py"): frozenset({2})})
            self.assertIn("cafebabe", ok_spy.call_args_list[1].args[0])


class MutationOperatorsUnitTests(unittest.TestCase):
    """High-kill-rate unit tests for mutation_operators.py operators, L1 filters, and TCE."""

    def test_individual_operators_bool_exclusion_subsumption_and_boundaries(self) -> None:
        comp_op = mutation_operators.ComparisonOpMutator()
        self.assertEqual(comp_op.plan_mutations(ast.parse("x").body[0]), [])
        comp_node = ast.parse("a < b").body[0].value  # type: ignore[attr-defined]
        plans = comp_op.plan_mutations(comp_node)
        self.assertEqual(len(plans), 1)
        mutated_comp = comp_op.apply_mutation(comp_node, plans[0][1])
        self.assertIsInstance(mutated_comp.ops[0], ast.LtE)  # type: ignore[attr-defined]

        bool_op = mutation_operators.BooleanOpMutator()
        and_node = ast.parse("a and b").body[0].value  # type: ignore[attr-defined]
        self.assertEqual(bool_op.plan_mutations(and_node)[0][0], "and -> or")
        or_node = ast.parse("a or b").body[0].value  # type: ignore[attr-defined]
        or_plans = bool_op.plan_mutations(or_node)
        self.assertEqual(or_plans[0][0], "or -> and")
        self.assertIsInstance(bool_op.apply_mutation(or_node, or_plans[0][1]).op, ast.And)  # type: ignore[attr-defined]
        self.assertEqual(bool_op.plan_mutations(ast.BoolOp(op=ast.AST(), values=[])), [])  # type: ignore[arg-type]

        unary_op = mutation_operators.UnaryNotMutator()
        not_node = ast.parse("not flag").body[0].value  # type: ignore[attr-defined]
        self.assertEqual(len(unary_op.plan_mutations(not_node)), 1)
        self.assertIsInstance(unary_op.apply_mutation(not_node, {}), ast.Name)
        neg_node = ast.parse("-flag").body[0].value  # type: ignore[attr-defined]
        self.assertIs(unary_op.apply_mutation(neg_node, {}), neg_node)

        const_op = mutation_operators.BoundaryConstantMutator()
        self.assertEqual(const_op.plan_mutations(ast.Constant(value=True)), [])
        self.assertEqual(const_op.plan_mutations(ast.Constant(value=False)), [])
        self.assertEqual(const_op.plan_mutations(ast.Constant(value="text")), [])
        self.assertEqual(const_op.plan_mutations(ast.Constant(value=5)), [("5 -> 6", {"new_value": 6}), ("5 -> 4", {"new_value": 4})])
        self.assertEqual(const_op.apply_mutation(ast.Constant(value=5), {"new_value": 6}).value, 6)  # type: ignore[attr-defined]
        dummy_name = ast.Name(id="x")
        self.assertIs(const_op.apply_mutation(dummy_name, {"new_value": 6}), dummy_name)
        self.assertEqual(len(const_op.plan_mutations(ast.Constant(value=10000))), 2)
        self.assertEqual(const_op.plan_mutations(ast.Constant(value=10001)), [])

        branch_op = mutation_operators.BranchInvertMutator()
        self.assertEqual(branch_op.plan_mutations(ast.parse("if a == b:\n    pass").body[0]), [])
        self.assertEqual(branch_op.plan_mutations(ast.parse("if not x:\n    pass").body[0]), [])
        lt_if = ast.parse("if a < b:\n    pass").body[0]
        self.assertEqual(len(branch_op.plan_mutations(lt_if)), 1)
        self.assertIsInstance(branch_op.apply_mutation(lt_if, {}).test, ast.UnaryOp)  # type: ignore[attr-defined]
        self.assertIs(branch_op.apply_mutation(dummy_name, {}), dummy_name)
        self.assertEqual(len(branch_op.plan_mutations(ast.parse("if a == b == c:\n    pass").body[0])), 1)
        ifexp_node = ast.parse("1 if ready else 2").body[0].value  # type: ignore[attr-defined]
        self.assertEqual(len(branch_op.plan_mutations(ifexp_node)), 1)

        ret_op = mutation_operators.ReturnValueMutator()
        self.assertEqual(ret_op.plan_mutations(ast.parse("def f():\n    return").body[0].body[0]), [])  # type: ignore[attr-defined]
        none_ret = ast.parse("def f():\n    return None").body[0].body[0]  # type: ignore[attr-defined]
        self.assertEqual(ret_op.plan_mutations(none_ret)[0][1]["value"], "")
        true_ret = ast.parse("def f():\n    return True").body[0].body[0]  # type: ignore[attr-defined]
        self.assertIs(ret_op.plan_mutations(true_ret)[0][1]["value"], False)
        expr_ret = ast.parse("def f(x):\n    return x").body[0].body[0]  # type: ignore[attr-defined]
        self.assertIsNone(ret_op.plan_mutations(expr_ret)[0][1]["value"])
        self.assertIsNone(ret_op.apply_mutation(expr_ret, {"value": None}).value.value)  # type: ignore[attr-defined]
        self.assertIs(ret_op.apply_mutation(dummy_name, {"value": None}), dummy_name)

    def test_l1_exclusions_tce_diff_summary_and_future_header(self) -> None:
        self.assertTrue(mutation_operators.is_main_guard_if(ast.parse("if __name__ == '__main__':\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertFalse(mutation_operators.is_main_guard_if(ast.parse("if flag:\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertFalse(mutation_operators.is_main_guard_if(ast.parse("if __name__ == other:\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertFalse(mutation_operators.is_main_guard_if(ast.parse("if __name__ != '__main__':\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertFalse(mutation_operators.is_main_guard_if(ast.parse("if other == '__main__':\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertTrue(mutation_operators.is_type_checking_if(ast.parse("if TYPE_CHECKING:\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertTrue(mutation_operators.is_type_checking_if(ast.parse("if typing.TYPE_CHECKING:\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertFalse(mutation_operators.is_type_checking_if(ast.parse("if typing.OTHER:\n    pass").body[0]))  # type: ignore[arg-type]

        self.assertFalse(mutation_operators.is_bytecode_equivalent("def (:", "x = 1\n"))
        self.assertFalse(mutation_operators.is_bytecode_equivalent("x = 1\n", "def (:"))
        self.assertFalse(mutation_operators.is_bytecode_equivalent("def (:", "def (:"))
        self.assertTrue(mutation_operators.is_bytecode_equivalent("x = (1, 2)\n", "x = (1, 2)\n"))
        self.assertFalse(mutation_operators.is_bytecode_equivalent("x = (1, 2)\n", "x = (1, 3)\n"))
        self.assertFalse(mutation_operators.is_bytecode_equivalent("assert x > 0\n", "assert x >= 0\n"))
        self.assertEqual(mutation_operators._summarize_statement_diff(["a"], ["a"]), "(AST change)")
        self.assertEqual(mutation_operators._summarize_statement_diff(["a", "b"], ["a"]), "b  ==>  ")
        self.assertEqual(mutation_operators._summarize_statement_diff(["a"], ["a", "c"]), "  ==>  c")
        self.assertEqual(mutation_operators._summarize_statement_diff(["x = 1"], ["x = 2"]), "x = 1  ==>  x = 2")

    def test_generate_mutants_l1_annotations_pragma_tce_and_allowed_span(self) -> None:
        source = (
            "from __future__ import annotations\n"
            "from math import floor\n"
            "__all__ = ['calc', 1]\n"
            "other_global = 2  # pragma: no mutate\n"
            "kept_global = 3\n"
            "if typing.TYPE_CHECKING:\n"
            "    LIMIT: int = 1\n"
            "def calc(items: Literal[10] = 20) -> Literal[30]:\n"
            '    """Docstring."""\n'
            "    print(40)\n"
            "    total: Literal[50] = 60\n"
            "    part = items[::70]\n"
            "    assert total > 0\n"
            "    if (\n"
            "        total > 0\n"
            "        and kept_global > 0\n"
            "    ):\n"
            "        return total\n"
            "    return None\n"
            "def non_str_first() -> int:\n"
            "    print(99)\n"
            "    return 1\n"
        )
        cands_default, eq_default = mutation_operators.generate_mutants_for_source(source, "mod.py")
        cands_opt1, eq_opt1 = mutation_operators.generate_mutants_for_source(source, "mod.py", optimize=1)
        lines_default = {item.line_number for item in cands_default}
        self.assertNotIn(3, lines_default)
        self.assertNotIn(4, lines_default)
        self.assertIn(5, lines_default)
        self.assertNotIn(6, lines_default)
        self.assertNotIn(9, lines_default)
        self.assertIn(10, lines_default)
        self.assertIn(13, lines_default)
        self.assertIn(21, lines_default)
        self.assertNotIn(12, lines_default)
        self.assertEqual(eq_default, 0)
        self.assertEqual(eq_opt1, 3)
        self.assertEqual(cands_default[0].mutant_id.endswith(":1"), True)
        self.assertIn("==>", cands_default[0].unified_diff_line)
        self.assertIn("if typing.TYPE_CHECKING:", cands_default[0].mutated_source)
        self.assertIn("def non_str_first", cands_default[0].mutated_source)
        self.assertEqual(cands_default[0].mutated_source.count("kept_global"), 2)
        calc_cand = next(item for item in cands_default if item.line_number == 10)
        self.assertIn("def non_str_first", calc_cand.mutated_source)
        self.assertEqual(calc_cand.mutated_source.count("def calc("), 1)

        doc_tree = ast.parse("def f():\n    'doc'\n    return 1\n")
        doc_excluded = mutation_operators._collect_excluded_node_ids(doc_tree, ["def f():", "    'doc'", "    return 1"])
        func_body = doc_tree.body[0].body  # type: ignore[attr-defined]
        self.assertIn(id(func_body[0]), doc_excluded)
        self.assertNotIn(id(func_body[1]), doc_excluded)
        num_tree = ast.parse("def g():\n    123\n    'tail'\n")
        num_excluded = mutation_operators._collect_excluded_node_ids(num_tree, ["def g():", "    123", "    'tail'"])
        self.assertNotIn(id(num_tree.body[0].body[0]), num_excluded)  # type: ignore[attr-defined]
        self.assertNotIn(id(num_tree.body[0].body[1]), num_excluded)  # type: ignore[attr-defined]

    def test_generate_mutants_annotations_allowed_span_and_future_header(self) -> None:
        source = (
            "from __future__ import annotations\n"
            "def calc(items: Literal[10] = 20) -> Literal[30]:\n"
            "    total: Literal[50] = 60\n"
            "    if (\n"
            "        total > 0\n"
            "        and len(items) > 0\n"
            "    ):\n"
            "        return total\n"
            "    return None\n"
        )
        cands_default, _ = mutation_operators.generate_mutants_for_source(source, "mod.py")
        descs = [item.description for item in cands_default]
        self.assertIn("20 -> 21", descs)
        self.assertIn("60 -> 61", descs)
        self.assertNotIn("10 -> 11", descs)
        self.assertNotIn("30 -> 31", descs)
        self.assertNotIn("50 -> 51", descs)

        span_hit, _ = mutation_operators.generate_mutants_for_source(source, "mod.py", allowed_lines=frozenset({6}))
        self.assertTrue(any(item.line_number == 4 and item.operator_name == "BranchInvert" for item in span_hit))
        span_miss, _ = mutation_operators.generate_mutants_for_source(source, "mod.py", allowed_lines=frozenset({7}))
        self.assertFalse(any(item.line_number == 4 for item in span_miss))

        with mock.patch.object(mutation_operators, "_render_mutated_statement", return_value=None):
            none_cands, none_eq = mutation_operators.generate_mutants_for_source("x = 1\n", "one.py")
            self.assertEqual((none_cands, none_eq), ([], 2))
        self.assertEqual(mutation_operators._extract_future_header(ast.parse(source)), "from __future__ import annotations\n")
        self.assertEqual(mutation_operators._extract_future_header(ast.parse("x = 1\n")), "")

    def test_shebang_pep263_pragma_token_future_tce_and_multiline_default_span(self) -> None:
        self.assertEqual(mutation_operators._extract_leading_file_header(""), "")
        self.assertEqual(mutation_operators._extract_leading_file_header("#!/usr/bin/env python3"), "#!/usr/bin/env python3\n")
        self.assertEqual(mutation_operators._extract_leading_file_header("#!/usr/bin/env python3\nx = 1\n"), "#!/usr/bin/env python3\n")
        self.assertEqual(
            mutation_operators._extract_leading_file_header("#!/usr/bin/env python3\n# -*- coding: utf-8 -*-"),
            "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n",
        )
        self.assertEqual(mutation_operators._extract_leading_file_header("# coding: utf-8\nx = 1\n"), "# coding: utf-8\n")
        self.assertEqual(mutation_operators._extract_leading_file_header("\n# coding: utf-8\nx = 1\n"), "# coding: utf-8\n")
        self.assertEqual(mutation_operators._extract_leading_file_header("x = 1\n# coding: utf-8\n"), "")

        script_src = (
            "#!/usr/bin/env python3\n"
            "# -*- coding: utf-8 -*-\n"
            "from __future__ import annotations\n"
            "from math import floor\n"
            'literal_line = 7 if "# pragma: no mutate" else 8\n'
            "commented_line = 9  # ordinary comment\n"
            "def multi(\n"
            "    first: int = 80,\n"
            "    *,\n"
            "    second: int = 4,\n"
            ") -> int:\n"
            "    return first + second\n"
        )
        compiled_snippets: list[str] = []
        real_compile = mutation_operators._compile_normalized_bytecode

        def _spy_compile(snippet: str, *, optimize: int = 0) -> Any:
            compiled_snippets.append(snippet)
            return real_compile(snippet, optimize=optimize)

        with mock.patch.object(mutation_operators, "_compile_normalized_bytecode", side_effect=_spy_compile):
            cands, _ = mutation_operators.generate_mutants_for_source(script_src, "tool.py")

        self.assertTrue(cands[0].mutated_source.startswith("#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n"))
        self.assertTrue(any(item.line_number == 5 for item in cands))
        self.assertTrue(any(item.line_number == 6 for item in cands))
        self.assertTrue(any(snippet.startswith("from __future__ import annotations\nfrom math import floor") for snippet in compiled_snippets))
        self.assertTrue(all(snippet.count("from __future__ import annotations") <= 1 for snippet in compiled_snippets))

        default_80 = next(item for item in cands if item.description == "80 -> 81")
        default_4 = next(item for item in cands if item.description == "4 -> 5")
        self.assertEqual((default_80.line_number, default_80.end_line_number), (7, 8))
        self.assertEqual((default_4.line_number, default_4.end_line_number), (7, 10))
        self.assertTrue(mutation_models.candidate_intersects_lines(default_80, frozenset({7})))
        span_default_only, _ = mutation_operators.generate_mutants_for_source(script_src, "tool.py", allowed_lines=frozenset({8}))
        self.assertTrue(any(item.description == "80 -> 81" for item in span_default_only))
        self.assertEqual(mutation_operators._node_executable_span(ast.parse("x = 1\n").body[0]), (1, 1))


class MutationSandboxesAndSamplingUnitTests(unittest.TestCase):
    """High-kill-rate unit tests for mutation_sandboxes.py guards and unbiased sampling."""

    def test_outcome_translation_skip_rules_size_cap_venv_and_module_path(self) -> None:
        self.assertEqual(mutation_sandboxes._MAX_SANDBOX_FILE_BYTES, 10 * 1024 * 1024)
        cand = mutation_models.MutantCandidate("m:1:1", "m.py", 1, 0, "Op", "d", "x=1\n", "a ==> b")
        self.assertEqual(mutation_sandboxes.outcome_from_execution(cand, ProcessExecutionResult(exit_code=0, stdout="", stderr="", timed_out=False, duration_seconds=0.1, cancelled=True)).status, "ERROR")
        timeout_no_err = mutation_sandboxes.outcome_from_execution(cand, ProcessExecutionResult(exit_code=None, stdout="", stderr="", timed_out=True, duration_seconds=0.1, error=None))
        self.assertEqual((timeout_no_err.status, timeout_no_err.detail), ("TIMEOUT", "timeout"))
        timeout_with_err = mutation_sandboxes.outcome_from_execution(cand, ProcessExecutionResult(exit_code=None, stdout="", stderr="", timed_out=True, duration_seconds=0.1, error="to"))
        self.assertEqual((timeout_with_err.status, timeout_with_err.detail), ("TIMEOUT", "to"))
        self.assertEqual(mutation_sandboxes.outcome_from_execution(cand, ProcessExecutionResult(exit_code=None, stdout="", stderr="", timed_out=False, duration_seconds=0.1, error="err")).status, "ERROR")
        self.assertEqual(mutation_sandboxes.outcome_from_execution(cand, ProcessExecutionResult(exit_code=1, stdout="", stderr="", timed_out=False, duration_seconds=0.1)).status, "KILLED")
        self.assertEqual(mutation_sandboxes.outcome_from_execution(cand, ProcessExecutionResult(exit_code=0, stdout="", stderr="", timed_out=False, duration_seconds=0.1)).status, "SURVIVED")

        self.assertTrue(mutation_sandboxes._should_skip_copy_path(Path(".git/config"), ()))
        self.assertTrue(mutation_sandboxes._should_skip_copy_path(Path("cache.pyc"), ()))
        self.assertTrue(mutation_sandboxes._should_skip_copy_path(Path("notes.md.bak"), ()))
        self.assertTrue(mutation_sandboxes._should_skip_copy_path(Path("gen/skip.py"), ("gen/**",)))
        self.assertFalse(mutation_sandboxes._should_skip_copy_path(Path("src/app.py"), ("gen/**",)))

        self.assertEqual(mutation_sandboxes._path_to_dotted_module(Path("mypkg/__init__.py")), "mypkg")
        self.assertEqual(mutation_sandboxes._path_to_dotted_module(Path("mypkg/sub/mod.py")), "mypkg.sub.mod")

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            (root / "keep.yaml").write_text("ok: 1\n", encoding="utf-8")
            (root / "exact.bin").write_bytes(b"E" * 32)
            (root / "huge.bin").write_bytes(b"X" * 33)
            (root / "skip.py.bak").write_text("ignored\n", encoding="utf-8")
            (root / "m.py").write_text("x = 0\n", encoding="utf-8")
            (root / "gen").mkdir()
            (root / "gen" / "ignored.py").write_text("ignored\n", encoding="utf-8")
            with (
                mock.patch.object(mutation_sandboxes, "_MAX_SANDBOX_FILE_BYTES", 32),
                mock.patch.object(
                    mutation_sandboxes,
                    "run_isolated_command",
                    return_value=ProcessExecutionResult(exit_code=0, stdout="", stderr="", timed_out=False, duration_seconds=0.01),
                ),
            ):
                with mutation_sandboxes.ShadowCopySandbox(root, exclude_globs=("gen/**",)) as no_venv_sb:
                    self.assertFalse((no_venv_sb.sandbox_root / ".venv").is_symlink())
                    self.assertFalse((no_venv_sb.sandbox_root / ".venv").exists())
                (root / ".venv").mkdir()
                with mutation_sandboxes.ShadowCopySandbox(root, exclude_globs=("gen/**",)) as sandbox:
                    self.assertTrue((sandbox.sandbox_root / "keep.yaml").is_file())
                    self.assertTrue((sandbox.sandbox_root / "exact.bin").is_file())
                    self.assertFalse((sandbox.sandbox_root / "huge.bin").exists())
                    self.assertFalse((sandbox.sandbox_root / "skip.py.bak").exists())
                    self.assertFalse((sandbox.sandbox_root / "gen" / "ignored.py").exists())
                    self.assertTrue((sandbox.sandbox_root / ".venv").is_symlink())
                    self.assertEqual(sandbox.verify_baseline(sys.executable, ("-m", "unittest"), 5.0).exit_code, 0)
                    self.assertEqual(sandbox.execute_mutant(cand, sys.executable, ("-m", "unittest"), 5.0).status, "SURVIVED")

    def test_metapath_pythonpath_preservation_and_uniform_sampling(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            (root / "mypkg").mkdir()
            (root / "mypkg" / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "mypkg" / "mod.py").write_text("VALUE = 2\n", encoding="utf-8")
            sandbox = mutation_sandboxes.MetaPathImportSandbox(root)
            captured_envs: list[dict[str, str]] = []
            captured_is_package: list[bool] = []

            def _fake_exec(command: object, **kwargs: Any) -> ProcessExecutionResult:
                del command
                captured_envs.append(dict(kwargs["env"]))
                hook_dir = Path(kwargs["env"]["PYTHONPATH"].split(os.pathsep)[0])
                (hook_dir / mutation_sandboxes._HOOK_SENTINEL_FILENAME).write_text("activated", encoding="utf-8")
                return ProcessExecutionResult(exit_code=0, stdout="", stderr="", timed_out=False, duration_seconds=0.01)

            real_hook = mutation_sandboxes._write_sitecustomize_hook

            def _spy_hook(*args: Any, **kwargs: Any) -> None:
                captured_is_package.append(bool(kwargs.get("is_package")))
                real_hook(*args, **kwargs)

            with (
                mock.patch.object(mutation_sandboxes, "run_isolated_command", side_effect=_fake_exec),
                mock.patch.object(mutation_sandboxes, "_write_sitecustomize_hook", side_effect=_spy_hook),
            ):
                with mock.patch.dict(os.environ, {"PYTHONPATH": "/existing/site"}, clear=False):
                    baseline_exec = sandbox.verify_baseline(Path("mypkg/__init__.py"), sys.executable, ("-m", "unittest"), 5.0)
                    self.assertEqual(baseline_exec.exit_code, 0)
                with mock.patch.dict(os.environ, {"PYTHONPATH": ""}, clear=False):
                    mut_out = sandbox.execute_mutant(
                        mutation_models.MutantCandidate("m:1:1", "mypkg/mod.py", 1, 0, "Op", "d", "VALUE = 3\n", "2 ==> 3"),
                        sys.executable,
                        ("-m", "unittest"),
                        5.0,
                    )
                    self.assertEqual(mut_out.status, "SURVIVED")
            self.assertEqual(captured_is_package, [True, False])
            self.assertTrue(captured_envs[0]["PYTHONPATH"].endswith(f"{os.pathsep}/existing/site"))
            self.assertFalse(captured_envs[1]["PYTHONPATH"].endswith(os.pathsep))

        pool = [
            (mutation_models.MutantCandidate(f"m:{index}:{index}", "m.py", index, 0, "Op", "d", "x=1\n", "a==>b"), index < 18)
            for index in range(32)
        ]
        self.assertEqual(len(mutation_runner._sample_candidate_pool(pool, None)), 32)
        sampled_two = mutation_runner._sample_candidate_pool(pool, 2)
        self.assertEqual([covered for _, covered in sampled_two], [True, False])
        sampled_sixteen = mutation_runner._sample_candidate_pool(pool, 16)
        self.assertEqual(sum(1 for _, covered in sampled_sixteen if covered), 9)
        self.assertEqual(len(mutation_runner._sample_candidate_pool(pool, 32)), 32)
        self.assertEqual(len(mutation_runner._sample_candidate_pool(pool, 1)), 1)

    def test_r5_metapath_flag_and_sentinel_guards_and_u2028_operators(self) -> None:
        for invalid_command in (
            ("-E", "-B", "-m", "unittest"),
            ("-I", "-m", "unittest"),
            ("-S", "-m", "unittest"),
            ("-BE", "-m", "unittest"),
            ("-IS", "-m", "unittest"),
        ):
            with self.assertRaises(ValueError, msg=f"cmd={invalid_command!r}"):
                mutation_coverage.validate_metapath_test_command(invalid_command)
        mutation_coverage.validate_metapath_test_command(("-W", "Error", "-B", "-m", "unittest"))

        u2028_source = 'SEP = "\u2028"\ndef check(value: int) -> bool:\n    return value > 0\n'
        cands, _ = mutation_operators.generate_mutants_for_source(u2028_source, "u2028_mod.py")
        self.assertGreater(len(cands), 0)

        forged_ff_diff = (
            "diff --git a/real.py b/real.py\n"
            "+++ b/real.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+# ok\fdiff --git a/hijacked.py b/hijacked.py\f+++ b/hijacked.py\f@@ -0,0 +1,5 @@\n"
            "+x = 1\n"
        )
        self.assertEqual(mutation_git._parse_unified_diff_lines(forged_ff_diff), {Path("real.py"): frozenset({1, 2})})

        forged_dos_diff = (
            "diff --git a/real.py b/real.py\n"
            "+++ b/real.py\n"
            "@@ -0,0 +1,1 @@\n"
            "+# ok\u2028diff --git a/dos.py b/dos.py\u2028+++ b/dos.py\u2028@@ -0,0 +1,500000 @@\n"
        )
        self.assertEqual(mutation_git._parse_unified_diff_lines(forged_dos_diff), {Path("real.py"): frozenset({1})})

        huge_header_diff = "diff --git a/real.py b/real.py\n+++ b/real.py\n@@ -0,0 +1,500000 @@\n+only_one\n"
        self.assertEqual(mutation_git._parse_unified_diff_lines(huge_header_diff), {Path("real.py"): frozenset({1, 2})})
        self.assertIsNone(mutation_git._parse_range_token("+bad,1"))
        self.assertIsNone(mutation_git._parse_range_token("+-1,1"))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            (root / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
            sandbox = mutation_sandboxes.MetaPathImportSandbox(root)
            with mock.patch.object(
                mutation_sandboxes,
                "run_isolated_command",
                return_value=ProcessExecutionResult(0, "", "", False, 0.01),
            ):
                with self.assertRaisesRegex(RuntimeError, "did not intercept"):
                    sandbox.verify_baseline(Path("mod.py"), sys.executable, ("-m", "unittest"), 5.0)


class MutationRunnerUnitTests(unittest.TestCase):
    """High-kill-rate unit tests for quality_gates/mutation_runner.py guards, batches, and timeouts."""

    def _make_context(
        self,
        repo_root: Path,
        *,
        sandbox_mode: str = "shadow",
        max_workers: int = 1,
    ) -> mutation_runner._BatchExecutionContext:
        return mutation_runner._BatchExecutionContext(
            repo_root=repo_root,
            sandbox_mode=sandbox_mode,
            python_executable=sys.executable,
            test_command=("-B", "-m", "unittest"),
            timeout_seconds=5.0,
            max_workers=max_workers,
            exclude_globs=("*.bak",),
        )

    def _make_candidate(self, ident: str, file_path: str = "app.py", line: int = 1) -> mutation_models.MutantCandidate:
        return mutation_models.MutantCandidate(ident, file_path, line, 0, "Op", "desc", "x = 2\n", "1 ==> 2")

    def test_baseline_verifiers_and_baseline_suite_guards(self) -> None:
        context = self._make_context(Path("/tmp"))
        cancel_token = ReadOnlyCancelToken(False)
        shadow_sb = mock.MagicMock()

        shadow_sb.verify_baseline.return_value = ProcessExecutionResult(0, "", "", False, 0.05)
        mutation_runner._verify_shadow_baseline(shadow_sb, context, cancel_token)

        shadow_sb.verify_baseline.return_value = ProcessExecutionResult(None, "", "", False, 0.05, "Cancelled", cancelled=True)
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            mutation_runner._verify_shadow_baseline(shadow_sb, context, cancel_token)

        shadow_sb.verify_baseline.return_value = ProcessExecutionResult(2, "", "S" * 350, False, 0.05)
        with self.assertRaises(RuntimeError) as shadow_err:
            mutation_runner._verify_shadow_baseline(shadow_sb, context, cancel_token)
        self.assertTrue(str(shadow_err.exception).endswith("S" * 300))
        self.assertNotIn("S" * 301, str(shadow_err.exception))

        shadow_sb.verify_baseline.return_value = ProcessExecutionResult(3, "", "", False, 0.05, error=None)
        with self.assertRaisesRegex(RuntimeError, "exit 3"):
            mutation_runner._verify_shadow_baseline(shadow_sb, context, cancel_token)

        metapath_sb = mock.MagicMock()
        cands = [self._make_candidate("b:1:1", "b.py"), self._make_candidate("a:1:2", "a.py"), self._make_candidate("b:2:3", "b.py")]
        metapath_sb.verify_baseline.return_value = ProcessExecutionResult(0, "", "", False, 0.02)
        mutation_runner._verify_metapath_baseline(metapath_sb, cands, context, cancel_token)
        self.assertEqual([call.args[0] for call in metapath_sb.verify_baseline.call_args_list], [Path("a.py"), Path("b.py")])

        metapath_sb.verify_baseline.return_value = ProcessExecutionResult(None, "", "", False, 0.02, cancelled=True)
        with self.assertRaisesRegex(RuntimeError, "cancelled"):
            mutation_runner._verify_metapath_baseline(metapath_sb, cands, context, cancel_token)

        metapath_sb.verify_baseline.return_value = ProcessExecutionResult(4, "", "", False, 0.02, error="mp fail")
        with self.assertRaisesRegex(RuntimeError, "mp fail"):
            mutation_runner._verify_metapath_baseline(metapath_sb, cands, context, cancel_token)

        base_config = mutation_models.MutationRunConfig(Path("/tmp"), (Path("app.py"),), timeout_seconds=None)
        with mock.patch.object(
            mutation_runner,
            "run_isolated_command",
            return_value=ProcessExecutionResult(0, "", "", False, 0.42),
        ) as run_spy:
            self.assertEqual(mutation_runner._run_baseline_suite(Path("/tmp"), sys.executable, base_config, cancel_token), 0.42)
            self.assertEqual(run_spy.call_args.kwargs["timeout_seconds"], 120.0)

        explicit_config = mutation_models.MutationRunConfig(Path("/tmp"), (Path("app.py"),), timeout_seconds=9.5)
        with mock.patch.object(
            mutation_runner,
            "run_isolated_command",
            return_value=ProcessExecutionResult(1, "", "B" * 320, False, 0.1),
        ) as fail_run_spy:
            with self.assertRaises(RuntimeError) as base_err:
                mutation_runner._run_baseline_suite(Path("/tmp"), sys.executable, explicit_config, cancel_token)
            self.assertEqual(fail_run_spy.call_args.kwargs["timeout_seconds"], 9.5)
            self.assertTrue(str(base_err.exception).endswith("B" * 300))

    def test_metapath_and_shadow_batch_execution_cancellation_and_errors(self) -> None:
        context = self._make_context(Path("/tmp"), sandbox_mode="metapath", max_workers=2)
        cands = [self._make_candidate("m:1:1"), self._make_candidate("m:2:2"), self._make_candidate("m:3:3")]
        mp_sb = mock.MagicMock()
        mp_sb.execute_mutant.side_effect = lambda item, *args, **kwargs: mutation_models.MutantOutcome(item, "KILLED", 0.01)

        seq_outcomes = mutation_runner._run_metapath_batch(mp_sb, cands, context, 1, threading.Event(), ReadOnlyCancelToken(False))
        self.assertEqual([item.candidate.mutant_id for item in seq_outcomes], ["m:1:1", "m:2:2", "m:3:3"])

        par_outcomes = mutation_runner._run_metapath_batch(mp_sb, cands, context, 2, threading.Event(), ReadOnlyCancelToken(False))
        self.assertEqual([item.candidate.mutant_id for item in par_outcomes], ["m:1:1", "m:2:2", "m:3:3"])

        cancelled_mp = mock.MagicMock()
        canc_outcomes = mutation_runner._run_metapath_batch(cancelled_mp, cands, context, 2, threading.Event(), ReadOnlyCancelToken(True))
        self.assertTrue(all(item.status == "ERROR" and item.detail == "Cancelled" for item in canc_outcomes))
        cancelled_mp.execute_mutant.assert_not_called()

        boom_event = threading.Event()
        boom_sb = mock.MagicMock()
        boom_sb.execute_mutant.side_effect = RuntimeError("worker boom")
        with self.assertRaisesRegex(RuntimeError, "worker boom"):
            mutation_runner._run_metapath_batch(boom_sb, cands, context, 2, boom_event, boom_event)
        self.assertTrue(boom_event.is_set())

        bucket_cancel = threading.Event()
        fake_shadow = mock.MagicMock()
        fake_shadow.__enter__.return_value = fake_shadow

        def _shadow_exec(item: mutation_models.MutantCandidate, *args: Any, **kwargs: Any) -> mutation_models.MutantOutcome:
            del args, kwargs
            if item.mutant_id == "m:1:1":
                bucket_cancel.set()
            return mutation_models.MutantOutcome(item, "KILLED", 0.01)

        fake_shadow.execute_mutant.side_effect = _shadow_exec
        with mock.patch.object(mutation_runner, "ShadowCopySandbox", return_value=fake_shadow):
            bucket_results = mutation_runner._run_shadow_bucket([(0, cands[0]), (1, cands[1])], context, bucket_cancel)
        self.assertEqual((bucket_results[0][0], bucket_results[0][1].status), (0, "KILLED"))
        self.assertEqual((bucket_results[1][0], bucket_results[1][1].status, bucket_results[1][1].detail), (1, "ERROR", "Cancelled"))

        shadow_ok = mock.MagicMock()
        shadow_ok.__enter__.return_value = shadow_ok
        shadow_ok.verify_baseline.return_value = ProcessExecutionResult(0, "", "", False, 0.01)
        shadow_ok.execute_mutant.side_effect = lambda item, *args, **kwargs: mutation_models.MutantOutcome(item, "KILLED", 0.01)
        with mock.patch.object(mutation_runner, "ShadowCopySandbox", return_value=shadow_ok):
            serial_shadow = mutation_runner._run_shadow_batch(cands[:2], context, 1, threading.Event(), ReadOnlyCancelToken(False))
            parallel_shadow = mutation_runner._run_shadow_batch(cands, context, 2, threading.Event(), ReadOnlyCancelToken(False))
        self.assertEqual([item.candidate.mutant_id for item in serial_shadow], ["m:1:1", "m:2:2"])
        self.assertEqual([item.candidate.mutant_id for item in parallel_shadow], ["m:1:1", "m:2:2", "m:3:3"])

        shadow_boom_event = threading.Event()
        with (
            mock.patch.object(mutation_runner, "ShadowCopySandbox", return_value=shadow_ok),
            mock.patch.object(mutation_runner, "_run_shadow_bucket", side_effect=RuntimeError("shadow boom")),
        ):
            with self.assertRaisesRegex(RuntimeError, "shadow boom"):
                mutation_runner._run_shadow_batch(cands, context, 2, shadow_boom_event, shadow_boom_event)
        self.assertTrue(shadow_boom_event.is_set())

    def test_execute_batch_and_prepare_candidates_boundaries(self) -> None:
        self.assertEqual(
            mutation_runner._execute_candidate_batch([], self._make_context(Path("/tmp")), threading.Event(), ReadOnlyCancelToken(False)),
            [],
        )
        single_cand = [self._make_candidate("m:1:1")]
        zero_worker_context = self._make_context(Path("/tmp"), sandbox_mode="shadow", max_workers=0)
        with mock.patch.object(mutation_runner, "_run_shadow_batch", return_value=[]) as shadow_batch_spy:
            mutation_runner._execute_candidate_batch(single_cand, zero_worker_context, threading.Event(), ReadOnlyCancelToken(False))
            self.assertEqual(shadow_batch_spy.call_args.args[2], 1)

        metapath_context = self._make_context(Path("/tmp"), sandbox_mode="metapath", max_workers=4)
        with (
            mock.patch.object(mutation_runner, "_verify_metapath_baseline") as verify_mp_spy,
            mock.patch.object(mutation_runner, "_run_metapath_batch", return_value=[]) as mp_batch_spy,
        ):
            mutation_runner._execute_candidate_batch(single_cand, metapath_context, threading.Event(), ReadOnlyCancelToken(False))
            verify_mp_spy.assert_called_once()
            self.assertEqual(mp_batch_spy.call_args.args[3], 1)

        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir).resolve()
            (repo / "app.py").write_text("def check(value: int) -> bool:\n    assert value > 0\n    return value > 1\n", encoding="utf-8")
            (repo / "other.py").write_text("FLAG = 1\n", encoding="utf-8")
            prep_config = mutation_models.MutationRunConfig(
                repo,
                (Path("app.py"), Path("other.py")),
                allowed_lines_by_file={Path("app.py"): frozenset({2, 3})},
                max_mutants=2,
            )
            to_exec, skipped, eq_total = mutation_runner._prepare_candidates(
                prep_config, repo, {Path("app.py"): frozenset({3})}, optimize=1
            )
            self.assertEqual(eq_total, 3)
            self.assertEqual(len(to_exec) + len(skipped), 2)
            self.assertTrue(all(item.status == "UNCOVERED_SKIP" for item in skipped))

    def test_run_mutation_audit_validation_and_adaptive_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir).resolve()
            (repo / "app.py").write_text("def check(value: int) -> bool:\n    assert value > 0\n    return value > 1\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Test command"):
                mutation_runner.run_mutation_audit(mutation_models.MutationRunConfig(repo, (Path("app.py"),), test_command=()))
            with self.assertRaisesRegex(ValueError, "max_mutants"):
                mutation_runner.run_mutation_audit(mutation_models.MutationRunConfig(repo, (Path("app.py"),), max_mutants=0))

            recorded_batch_timeouts: list[float] = []
            recorded_cov_timeouts: list[float] = []

            def _fake_cov(*args: Any, **kwargs: Any) -> dict[Path, frozenset[int]]:
                del kwargs
                recorded_cov_timeouts.append(float(args[4]))
                return {Path("app.py"): frozenset({2, 3})}

            def _fake_exec_batch(candidates: Any, batch_context: Any, *args: Any) -> list[mutation_models.MutantOutcome]:
                del args
                recorded_batch_timeouts.append(batch_context.timeout_seconds)
                return [mutation_models.MutantOutcome(item, "KILLED", 0.01) for item in candidates]

            with (
                mock.patch.object(mutation_runner, "resolve_target_python", return_value=sys.executable),
                mock.patch.object(mutation_runner, "_run_baseline_suite", side_effect=[0.1, 10.0, 0.2]),
                mock.patch.object(mutation_runner, "collect_covered_lines", side_effect=_fake_cov) as cov_spy,
                mock.patch.object(mutation_runner, "_execute_candidate_batch", side_effect=_fake_exec_batch),
            ):
                fast_rep = mutation_runner.run_mutation_audit(
                    mutation_models.MutationRunConfig(repo, (Path("app.py"),), coverage_guided=True, max_mutants=1, min_score_percent=85.0)
                )
                slow_rep = mutation_runner.run_mutation_audit(
                    mutation_models.MutationRunConfig(repo, (Path("app.py"),), coverage_guided=True, max_mutants=1)
                )
                explicit_rep = mutation_runner.run_mutation_audit(
                    mutation_models.MutationRunConfig(repo, (Path("app.py"),), coverage_guided=False, timeout_seconds=12.0, max_mutants=1)
                )
            self.assertEqual(recorded_batch_timeouts, [2.0, 50.0, 12.0])
            self.assertEqual(recorded_cov_timeouts, [30.0, 50.0])
            self.assertEqual(cov_spy.call_count, 2)
            self.assertEqual((fast_rep.verdict, slow_rep.verdict, explicit_rep.verdict), ("PASS", "PASS", "PASS"))


if __name__ == "__main__":
    unittest.main()
