# ---
# title: test-quality-gates-fitness-unit
# description: Architectural Fitness 하위 7모듈(ratchet · models · fitness · render · metrics · graph · py39) 고살상률 직접 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] quality_gates/fitness*.py(33.64%~53.23%)에서 래칫 검증·덮어쓰기·순서 독립성·구 포맷 호환,
#   strict=False WARN 판정, target_python=3.10 분기, FF-01~FF-07 경계값 및 가드 변이가 생존했다.
#   고속 인프로세스 직접 단위 테스트로 전 피트니스 모듈 >= 85% Mutation Score를 달성한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외), 유닛 테스팅 단위 테스트(Vladimir Khorikov),
#   레거시코드활용전략(Michael Feathers).
#   참고 논문·표준: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf),
#   PEP 604, ISO/IEC/IEEE 29119-4:2021, ISTQB CTFL v4.0.1.
# [동작] 입력: 합성 Python AST 소스, FitnessThresholds, FitnessViolation, 베이스라인 JSON 파일 →
#   처리: ratchet/models/fitness/render/metrics/graph/py39 7개 모듈의 모든 분기·경계·오류 경로를 직접 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_quality_gates_fitness_unit.py -v`, `tests/test_quality_gates_mutation.py`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] Python 3.10+ 구문(Match/TryStar/TypeAlias)은 현재 인터프리터가 파싱할 수 있는 노드로 교차 검증한다.

from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

from quality_gates import (
    fitness,
    fitness_graph,
    fitness_metrics,
    fitness_models,
    fitness_py39,
    fitness_ratchet,
    fitness_render,
)


def _parsed_module(
    source_text: str,
    *,
    module_name: str = "sample",
    relative_path: str = "sample.py",
    is_package: bool = False,
) -> fitness_models.ParsedModule:
    tree = ast.parse(source_text, filename=relative_path)
    return fitness_models.ParsedModule(
        module_name=module_name,
        relative_path=relative_path,
        tree=tree,
        has_future_annotations=fitness_models.has_future_annotations(tree),
        is_package=is_package,
    )


class FitnessRatchetAndCoreUnitTests(unittest.TestCase):
    """High-kill-rate direct unit tests for fitness_ratchet, fitness_models, fitness, and fitness_render."""

    def test_ratchet_legacy_int_order_independence_overwrite_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            missing_path = root / "absent.json"
            self.assertEqual(fitness_ratchet.load_ratchet_baseline(missing_path), {})

            legacy_path = root / "legacy.json"
            legacy_path.write_text(json.dumps({"entries": {"FF-01:a.py:f": 70, "FF-01:a.py:z": 0, "FF-01:a.py:l": [0]}}), encoding="utf-8")
            self.assertEqual(
                fitness_ratchet.load_ratchet_baseline(legacy_path),
                {"FF-01:a.py:f": (70,), "FF-01:a.py:z": (0,), "FF-01:a.py:l": (0,)},
            )

            viol_70 = fitness_models.make_violation("FF-01", "MUST", "a.py", "f", 1, (70, 65), "m1")
            viol_80 = fitness_models.make_violation("FF-01", "MUST", "a.py", "f", 2, (80, 65), "m2")
            viol_zero = fitness_models.make_violation("FF-05", "SHOULD", "a.py", "g", 3, (0, 0), "m3")

            active_legacy, suppressed_legacy = fitness_ratchet.apply_ratchet_baseline([viol_70, viol_80], {"FF-01:a.py:f": 70})
            self.assertEqual((len(active_legacy), suppressed_legacy), (1, 1))
            self.assertEqual(active_legacy[0].actual_value, 80)
            over_cap, over_sup = fitness_ratchet.apply_ratchet_baseline([viol_80], {"FF-01:a.py:f": [70]})
            self.assertEqual((len(over_cap), over_sup), (1, 0))
            self.assertEqual(fitness_ratchet.apply_ratchet_baseline([viol_zero], {"FF-05:a.py:g": [0]})[1], 0)
            self.assertEqual(fitness_ratchet.apply_ratchet_baseline([viol_zero], {"FF-05:a.py:g": [1]})[1], 1)

            active_none, suppressed_none = fitness_ratchet.apply_ratchet_baseline([viol_70], {})
            self.assertEqual((len(active_none), suppressed_none), (1, 0))

            # Order independence for multiset best-fit matching
            act_a, sup_a = fitness_ratchet.apply_ratchet_baseline([viol_70, viol_80], {"FF-01:a.py:f": [80, 70]})
            act_b, sup_b = fitness_ratchet.apply_ratchet_baseline([viol_80, viol_70], {"FF-01:a.py:f": [70, 80]})
            self.assertEqual((act_a, sup_a, act_b, sup_b), ([], 2, [], 2))

            # Overwrite existing regular baseline file and reject directory path
            baseline_file = root / "ratchet.json"
            fitness_ratchet.save_ratchet_baseline(baseline_file, [viol_70, viol_zero])
            self.assertIn('\n  "entries":', baseline_file.read_text(encoding="utf-8"))
            self.assertEqual(fitness_ratchet.load_ratchet_baseline(baseline_file)["FF-05:a.py:g"], (1,))
            fitness_ratchet.save_ratchet_baseline(baseline_file, [viol_80])
            self.assertEqual(fitness_ratchet.load_ratchet_baseline(baseline_file), {"FF-01:a.py:f": (80,)})
            with self.assertRaises(ValueError):
                fitness_ratchet.save_ratchet_baseline(root, [viol_70])
            with self.assertRaises(ValueError):
                fitness_ratchet.load_ratchet_baseline(root)

            for bad_payload, expected_exc in (
                ([], TypeError),
                ({"entries": []}, TypeError),
                ({"entries": {"k": True}}, TypeError),
                ({"entries": {"k": "bad"}}, TypeError),
                ({"entries": {"k": -1}}, ValueError),
                ({"entries": {"k": [True]}}, ValueError),
                ({"entries": {"k": ["x"]}}, ValueError),
                ({"entries": {"k": [-1]}}, ValueError),
            ):
                bad_file = root / "bad.json"
                bad_file.write_text(json.dumps(bad_payload), encoding="utf-8")
                with self.assertRaises(expected_exc):
                    fitness_ratchet.load_ratchet_baseline(bad_file)

    def test_models_discovery_version_globs_and_fitness_orchestrator_and_render(self) -> None:
        defaults = fitness_models.FitnessThresholds()
        self.assertEqual(
            (
                defaults.max_function_lines,
                defaults.max_parameters,
                defaults.max_nesting_depth,
                defaults.max_cyclomatic_complexity,
                defaults.max_internal_fan_out,
                defaults.max_total_imports,
                defaults.target_python,
                defaults.check_naming,
            ),
            (65, 7, 3, 12, 12, 15, "3.9", True),
        )
        self.assertEqual(fitness_models.parse_target_python_version("2.7"), (2, 7))
        with self.assertRaises(ValueError):
            fitness_models.parse_target_python_version("3")
        with self.assertRaises(ValueError):
            fitness_models.parse_target_python_version("1.9")
        with self.assertRaises(ValueError):
            fitness_models.parse_target_python_version("3.x")

        self.assertFalse(fitness_models.matches_exclude_globs("a/b.py", ()))
        self.assertTrue(fitness_models.matches_exclude_globs("gen", ("gen/**",)))
        self.assertTrue(fitness_models.matches_exclude_globs("gen/sub/x.py", ("gen\\**",)))
        self.assertTrue(fitness_models.matches_exclude_globs("pkg/test_a.py", ("test_*.py",)))
        self.assertFalse(fitness_models.matches_exclude_globs("src/app.py", ("gen/**", "test_*.py")))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            (root / "pkg").mkdir()
            init_file = root / "pkg" / "__init__.py"
            init_file.write_text("from __future__ import annotations\nAlias = int | str\n", encoding="utf-8")
            (root / "pkg" / "warn_only.py").write_text("def sample(rc: int) -> int:\n    return rc\n", encoding="utf-8")
            (root / "pkg" / "broken.py").write_text("def broken(:\n", encoding="utf-8")
            (root / "pkg" / "skip.py.bak").write_text("x = 1\n", encoding="utf-8")
            (root / "pkg" / "notes.txt").write_text("hi\n", encoding="utf-8")
            (root / "pkg" / "excluded_gen.py").write_text("x = 1\n", encoding="utf-8")
            (root / "pkg" / ".git").mkdir()
            (root / "pkg" / ".git" / "inside.py").write_text("x = 1\n", encoding="utf-8")
            discovered = fitness_models.discover_python_files(
                [Path("pkg"), Path("pkg/skip.py.bak"), Path("pkg/notes.txt"), init_file],
                root,
                exclude_globs=("**/excluded_*.py",),
            )
            discovered_names = [item.name for item in discovered]
            self.assertEqual(discovered_names, ["__init__.py", "broken.py", "warn_only.py"])
            self.assertEqual(fitness_models.file_to_module_name(init_file, root), "pkg")
            self.assertEqual(fitness_models.file_to_module_name(Path("/outside/other.py"), root), "other")
            self.assertEqual(fitness_models.relative_display_path(Path("/outside/other.py"), root), "/outside/other.py")
            self.assertTrue(fitness_models.has_future_annotations(ast.parse("from __future__ import annotations\n")))
            self.assertFalse(fitness_models.has_future_annotations(ast.parse("from other import annotations\n")))
            self.assertFalse(fitness_models.has_future_annotations(ast.parse("from __future__ import division\n")))

    def test_fitness_orchestrator_verdicts_target_python_and_renderers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            (root / "pkg").mkdir()
            init_file = root / "pkg" / "__init__.py"
            init_file.write_text("from __future__ import annotations\nAlias = int | str\n", encoding="utf-8")
            (root / "pkg" / "warn_only.py").write_text("def sample(rc: int) -> int:\n    return rc\n", encoding="utf-8")
            (root / "pkg" / "broken.py").write_text("def broken(:\n", encoding="utf-8")

            warn_report = fitness.evaluate_architecture_fitness(
                root,
                [root / "pkg" / "warn_only.py"],
                strict=False,
            )
            self.assertEqual(warn_report.verdict, "WARN")
            strict_fail = fitness.evaluate_architecture_fitness(
                root,
                [root / "pkg" / "warn_only.py"],
                strict=True,
            )
            self.assertEqual(strict_fail.verdict, "FAIL")

            py310_report = fitness.evaluate_architecture_fitness(
                root,
                [init_file],
                thresholds=fitness_models.FitnessThresholds(target_python="3.10", check_naming=False),
            )
            self.assertEqual((py310_report.verdict, py310_report.violations), ("PASS", ()))
            py39_report = fitness.evaluate_architecture_fitness(
                root,
                [init_file],
                thresholds=fitness_models.FitnessThresholds(target_python="3.9", check_naming=False),
            )
            self.assertEqual(py39_report.verdict, "FAIL")

            broken_report = fitness.evaluate_architecture_fitness(root, [root / "pkg" / "broken.py"])
            broken_viol = broken_report.violations[0]
            self.assertEqual((broken_viol.rule_id, broken_viol.line_number, broken_viol.actual_value, broken_viol.threshold_value), ("FF-00", 1, 1, 0))

            (root / "relpkg").mkdir()
            (root / "relpkg" / "__init__.py").write_text("from . import sub\nVALUE = sub.DATA\n", encoding="utf-8")
            (root / "relpkg" / "sub.py").write_text("DATA = 1\n", encoding="utf-8")
            rel_report = fitness.evaluate_architecture_fitness(root, [root / "relpkg"], thresholds=fitness_models.FitnessThresholds(check_naming=False))
            self.assertEqual(rel_report.coupling_metrics[0].efferent_internal, 1)

            rendered_dict = fitness_render.fitness_report_to_dict(warn_report)
            self.assertEqual(rendered_dict["summary"]["should_violations"], 1)  # type: ignore[index]
            self.assertEqual(rendered_dict["summary"]["must_violations"], 0)  # type: ignore[index]
            must_dict = fitness_render.fitness_report_to_dict(py39_report)
            self.assertEqual(must_dict["summary"]["must_violations"], 1)  # type: ignore[index]
            self.assertIn("\x1b[32mPASS\x1b[0m", fitness_render.render_fitness_report_text(py310_report, True))
            self.assertIn("\x1b[33mWARN\x1b[0m", fitness_render.render_fitness_report_text(warn_report, True))
            self.assertIn("\x1b[33mSHOULD\x1b[0m", fitness_render.render_fitness_report_text(warn_report, True))
            self.assertIn("\x1b[31mFAIL\x1b[0m", fitness_render.render_fitness_report_text(py39_report, True))
            self.assertIn("\x1b[31mMUST\x1b[0m", fitness_render.render_fitness_report_text(py39_report, True))
            self.assertNotIn("\x1b[", fitness_render.render_fitness_report_text(py39_report, False))


class FitnessMetricsUnitTests(unittest.TestCase):
    """High-kill-rate direct unit tests for quality_gates/fitness_metrics.py boundaries."""

    def test_parameter_counts_length_nesting_and_mccabe_boundaries(self) -> None:
        source = (
            "class Holder:\n"
            "    def ok_seven(self, a1, a2, /, a3, a4, *args, a5, **kwargs):\n"
            "        return a1\n"
            "    @classmethod\n"
            "    def bad_eight(cls, a1, a2, a3, a4, a5, a6, *args, **kwargs):\n"
            "        return a1\n"
            "def loops_and_try(items, flag):\n"
            "    for item in items:\n"
            "        while flag:\n"
            "            with open('x') as handle:\n"
            "                try:\n"
            "                    flag = False\n"
            "                except OSError:\n"
            "                    pass\n"
            "                else:\n"
            "                    pass\n"
            "                finally:\n"
            "                    pass\n"
            "    else:\n"
            "        pass\n"
            "    def inner():\n"
            "        if flag:\n"
            "            if flag:\n"
            "                if flag:\n"
            "                    if flag:\n"
            "                        return 1\n"
            "        return 0\n"
            "    return [item for item in items if item and flag or item]\n"
        )
        parsed = _parsed_module(source)
        funcs = dict(fitness_metrics.iter_functions_with_qualname(parsed.tree))
        self.assertEqual(fitness_metrics.count_function_parameters(funcs["Holder.ok_seven"]), 7)
        self.assertEqual(fitness_metrics.count_function_parameters(funcs["Holder.bad_eight"]), 8)
        self.assertEqual(fitness_metrics.compute_real_nesting_depth(funcs["loops_and_try"]), 4)
        self.assertEqual(fitness_metrics.compute_mccabe_complexity(funcs["loops_and_try"]), 8)

        body_62 = "".join("    total += 1\n" for _ in range(62))
        boundary_src = (
            f"def exact_65() -> int:\n    total = 0\n{body_62}    return total\n"
            f"def over_66() -> int:\n    total = 0\n{body_62}    total += 1\n    return total\n"
        )
        violations = fitness_metrics.evaluate_function_metrics(_parsed_module(boundary_src), fitness_models.FitnessThresholds())
        ff01_symbols = [item.symbol_name for item in violations if item.rule_id == "FF-01"]
        self.assertEqual(ff01_symbols, ["over_66"])

        cc_12_src = "def cc_exact(x):\n" + "".join(f"    if x == {index}:\n        return {index}\n" for index in range(11)) + "    return 0\n"
        cc_13_src = "def cc_over(x):\n" + "".join(f"    if x == {index}:\n        return {index}\n" for index in range(12)) + "    return 0\n"
        self.assertEqual(fitness_metrics.evaluate_function_metrics(_parsed_module(cc_12_src), fitness_models.FitnessThresholds()), [])
        over_viols = fitness_metrics.evaluate_function_metrics(_parsed_module(cc_13_src), fitness_models.FitnessThresholds())
        self.assertEqual([item.symbol_name for item in over_viols], ["cc_over#cc"])

    def test_naming_loop_span_boundary_dunders_except_and_starred_targets(self) -> None:
        source = (
            "__custom__ = 1\n"
            "_ = 2\n"
            "def loop_spans(items: list[int]) -> int:\n"
            "    total = 0\n"
            "    for i in items:\n"
            "        total += 1\n"
            "        total += 1\n"
            "        total += 1\n"
            "        total += i\n"
            "    for j in items:\n"
            "        total += 1\n"
            "        total += 1\n"
            "        total += 1\n"
            "        total += 1\n"
            "        total += j\n"
            "    try:\n"
            "        [first, *x] = items\n"
            "    except ValueError as e:\n"
            "        return len(x) + int(bool(e)) + first\n"
            "    return total\n"
        )
        violations = fitness_metrics.evaluate_naming_rules(_parsed_module(source))
        by_sym = {item.symbol_name: item for item in violations}
        self.assertNotIn("global:__custom__", by_sym)
        self.assertNotIn("global:_", by_sym)
        self.assertNotIn("loop_spans.i", by_sym)
        self.assertEqual((by_sym["loop_spans.j"].actual_value, by_sym["loop_spans.j"].threshold_value), (5, 4))
        self.assertEqual((by_sym["loop_spans.x"].actual_value, by_sym["loop_spans.x"].threshold_value), (1, 0))
        self.assertIn("loop_spans.e", by_sym)

    def test_compound_bodies_try_trystar_and_match_discovery(self) -> None:
        self.assertEqual(fitness_metrics.iter_compound_statement_bodies(ast.Pass()), [])
        compound_src = (
            "def outer(items, flag):\n"
            "    if flag:\n"
            "        def in_if():\n"
            "            return 1\n"
            "    else:\n"
            "        def in_else():\n"
            "            return 2\n"
            "    for item in items:\n"
            "        def in_for():\n"
            "            return item\n"
            "    with open('a'):\n"
            "        def in_with():\n"
            "            return 3\n"
            "    try:\n"
            "        def in_try():\n"
            "            return 4\n"
            "    except ValueError:\n"
            "        def in_except():\n"
            "            return 5\n"
            "    else:\n"
            "        def in_try_else():\n"
            "            return 6\n"
            "    finally:\n"
            "        def in_finally():\n"
            "            return 7\n"
        )
        found_funcs = dict(fitness_metrics.iter_functions_with_qualname(_parsed_module(compound_src).tree))
        for expected_name in ("outer.in_if", "outer.in_else", "outer.in_for", "outer.in_with", "outer.in_try", "outer.in_except", "outer.in_try_else", "outer.in_finally"):
            self.assertIn(expected_name, found_funcs)

        synthetic_case = type("match_case", (ast.AST,), {"body": [ast.Pass()], "pattern": None, "guard": None})()
        synthetic_match = type("Match", (ast.stmt,), {"cases": [synthetic_case]})()
        synthetic_trystar = type("TryStar", (ast.stmt,), {"body": [ast.Pass()], "handlers": [], "orelse": [], "finalbody": []})()
        self.assertEqual(len(fitness_metrics.iter_compound_statement_bodies(synthetic_match)), 1)
        self.assertEqual(len(fitness_metrics.iter_compound_statement_bodies(synthetic_trystar)), 3)
        self.assertEqual(fitness_metrics._match_nesting_depth(type("Match", (ast.stmt,), {"cases": []})(), 2), 2)
        self.assertEqual(fitness_metrics._statement_nesting_depth(synthetic_match, 0), 1)
        self.assertEqual(fitness_metrics._statement_nesting_depth(synthetic_trystar, 0), 1)

    def test_nesting_depth_elif_else_if_bool_comp_and_match_cc(self) -> None:
        depth_src = (
            "def flat_elif(choice):\n"
            "    if choice == 1:\n"
            "        return 1\n"
            "    elif choice == 2:\n"
            "        return 2\n"
            "    else:\n"
            "        return 3\n"
            "def nested_else_if(choice):\n"
            "    if choice == 1:\n"
            "        return 1\n"
            "    else:\n"
            "        if choice == 2:\n"
            "            return 2\n"
            "def deeper_try_else(items):\n"
            "    try:\n"
            "        pass\n"
            "    except OSError:\n"
            "        pass\n"
            "    else:\n"
            "        if items:\n"
            "            return 1\n"
            "def deeper_loop_else_try_except_finally(items, flag):\n"
            "    for item in items:\n"
            "        pass\n"
            "    else:\n"
            "        if flag:\n"
            "            pass\n"
            "    try:\n"
            "        pass\n"
            "    except OSError:\n"
            "        if flag:\n"
            "            pass\n"
            "    try:\n"
            "        pass\n"
            "    finally:\n"
            "        if flag:\n"
            "            pass\n"
            "def bool_and_comp(items, alpha, beta, gamma):\n"
            "    flag = alpha and beta and gamma\n"
            "    pick = 1 if flag else 2\n"
            "    return [item for item in items if item > 0 if item < 9] or [item for item in items] or pick\n"
        )
        depth_funcs = dict(fitness_metrics.iter_functions_with_qualname(_parsed_module(depth_src).tree))
        self.assertEqual(fitness_metrics.compute_real_nesting_depth(depth_funcs["flat_elif"]), 1)
        self.assertEqual(fitness_metrics.compute_real_nesting_depth(depth_funcs["nested_else_if"]), 2)
        self.assertEqual(fitness_metrics.compute_real_nesting_depth(depth_funcs["deeper_try_else"]), 2)
        self.assertEqual(fitness_metrics.compute_real_nesting_depth(depth_funcs["deeper_loop_else_try_except_finally"]), 2)
        self.assertEqual(fitness_metrics.compute_mccabe_complexity(depth_funcs["bool_and_comp"]), 10)
        for single_src, expected_depth in (
            ("def only_for_else(items, flag):\n    for item in items:\n        pass\n    else:\n        if flag:\n            pass\n", 2),
            ("def only_except(flag):\n    try:\n        pass\n    except OSError:\n        if flag:\n            pass\n", 2),
            ("def only_finally(flag):\n    try:\n        pass\n    finally:\n        if flag:\n            pass\n", 2),
        ):
            single_func = fitness_metrics.iter_functions_with_qualname(_parsed_module(single_src).tree)[0][1]
            self.assertEqual(fitness_metrics.compute_real_nesting_depth(single_func), expected_depth)

    def test_match_case_asymmetric_mccabe_and_depth(self) -> None:
        wild_pat = type("MatchAs", (ast.AST,), {"pattern": None})()
        refutable_pat = type("MatchValue", (ast.AST,), {})()
        self.assertEqual(fitness_metrics._match_case_branch_increment(type("match_case", (ast.AST,), {"pattern": wild_pat, "guard": None})()), 0)
        self.assertEqual(fitness_metrics._match_case_branch_increment(type("match_case", (ast.AST,), {"pattern": wild_pat, "guard": ast.Constant(True)})()), 1)
        self.assertEqual(fitness_metrics._match_case_branch_increment(type("match_case", (ast.AST,), {"pattern": refutable_pat, "guard": None})()), 1)
        self.assertEqual(fitness_metrics._match_case_branch_increment(type("match_case", (ast.AST,), {"pattern": refutable_pat, "guard": ast.Constant(True)})()), 2)
        self.assertEqual(fitness_metrics._node_branch_increment(type("match_case", (ast.AST,), {"pattern": refutable_pat, "guard": None})()), 1)
        if sys.version_info >= (3, 10):
            match_src = (
                "def wild_only(value):\n"
                "    match value:\n"
                "        case _:\n"
                "            return 1\n"
                "def guarded_refutable(value, ready):\n"
                "    match value:\n"
                "        case 1 if ready:\n"
                "            if ready:\n"
                "                return 1\n"
                "def unguarded_refutable(value):\n"
                "    match value:\n"
                "        case 1:\n"
                "            return 1\n"
                "def guarded_wild(value, ready):\n"
                "    match value:\n"
                "        case _ if ready:\n"
                "            return 1\n"
            )
            match_funcs = dict(fitness_metrics.iter_functions_with_qualname(_parsed_module(match_src).tree))
            self.assertEqual(fitness_metrics.compute_mccabe_complexity(match_funcs["wild_only"]), 1)
            self.assertEqual(fitness_metrics.compute_mccabe_complexity(match_funcs["unguarded_refutable"]), 2)
            self.assertEqual(fitness_metrics.compute_mccabe_complexity(match_funcs["guarded_wild"]), 2)
            self.assertEqual(fitness_metrics.compute_mccabe_complexity(match_funcs["guarded_refutable"]), 4)
            self.assertEqual(fitness_metrics.compute_real_nesting_depth(match_funcs["guarded_refutable"]), 2)

    def test_exact_metric_fields_and_non_dunder_predicates(self) -> None:
        metric_src = (
            "def bad_metrics(p1, p2, p3, p4, p5, p6, p7, p8):\n"
            "    if p1:\n"
            "        if p2:\n"
            "            if p3:\n"
            "                if p4:\n"
            "                    return 1\n"
            "    return 0\n"
        )
        metric_viols = fitness_metrics.evaluate_function_metrics(_parsed_module(metric_src), fitness_models.FitnessThresholds())
        by_rule = {item.rule_id: item for item in metric_viols}
        self.assertEqual((by_rule["FF-02"].line_number, by_rule["FF-02"].actual_value, by_rule["FF-02"].threshold_value), (1, 8, 7))
        self.assertEqual((by_rule["FF-03"].line_number, by_rule["FF-03"].actual_value, by_rule["FF-03"].threshold_value, by_rule["FF-03"].severity), (1, 4, 3, "MUST"))
        exact_ok_src = "def exact_bounds(p1, p2, p3, p4, p5, p6, p7):\n    if p1:\n        if p2:\n            if p3:\n                return 1\n    return 0\n"
        self.assertEqual(fitness_metrics.evaluate_function_metrics(_parsed_module(exact_ok_src), fitness_models.FitnessThresholds()), [])

        self.assertFalse(fitness_metrics._is_single_letter_identifier("__x__"))
        self.assertTrue(fitness_metrics._is_single_letter_identifier("__x"))
        self.assertTrue(fitness_metrics._is_single_letter_identifier("x__"))
        self.assertFalse(fitness_metrics._is_single_letter_identifier("_1"))
        self.assertFalse(fitness_metrics._has_forbidden_abbreviation("__rc__"))
        self.assertTrue(fitness_metrics._has_forbidden_abbreviation("__rc"))
        self.assertTrue(fitness_metrics._has_forbidden_abbreviation("rc__"))
        self.assertFalse(fitness_metrics._has_forbidden_abbreviation("___"))
        self.assertTrue(fitness_metrics._has_forbidden_abbreviation("raw_cmd_arg"))

    def test_classes_aliases_abbreviated_locals_and_match_bindings(self) -> None:
        naming_src = (
            "import os as rc\n"
            "import json as json_mod\n"
            "from pathlib import Path as p\n"
            "a, *b = [1, 2]\n"
            "tmp: int = 3\n"
            "class Cfg:\n"
            "    res: int = 1\n"
            "    z = 2\n"
            "def fn(self, first, /, *cmd, **val):\n"
            "    buf = 1\n"
            "    tmp = 0\n"
            "    padding = 0\n"
            "    return buf + padding + first + len(cmd) + len(val)\n"
        )
        naming_viols = fitness_metrics.evaluate_naming_rules(_parsed_module(naming_src))
        by_symbol = {item.symbol_name: item for item in naming_viols}
        self.assertNotIn("import-alias:json_mod", by_symbol)
        self.assertNotIn("fn(first)", by_symbol)
        for sym, expected_line, expected_actual in (
            ("import-alias:rc", 1, 1),
            ("import-alias:p", 3, 1),
            ("global:a", 4, 1),
            ("global:b", 4, 1),
            ("global:tmp", 5, 1),
            ("class:Cfg", 6, 1),
            ("Cfg.res", 7, 1),
            ("Cfg.z", 8, 1),
            ("fn", 9, 1),
            ("fn(cmd)", 9, 1),
            ("fn(val)", 9, 1),
            ("fn.buf", 10, 3),
            ("fn.tmp", 11, 1),
        ):
            self.assertIn(sym, by_symbol)
            found = by_symbol[sym]
            self.assertEqual((found.line_number, found.actual_value, found.threshold_value), (expected_line, expected_actual, 0), msg=sym)

        bound_set: set[str] = set()
        non_loop_set: set[str] = set()
        lines_map: dict[str, list[int]] = {}
        fitness_metrics._record_non_name_binding(type("MatchAs", (ast.AST,), {"name": "q", "lineno": 11})(), bound_set, non_loop_set, lines_map)
        fitness_metrics._record_non_name_binding(type("MatchStar", (ast.AST,), {"name": "rc", "lineno": 12})(), bound_set, non_loop_set, lines_map)
        self.assertEqual(bound_set, {"q", "rc"})
        self.assertEqual(non_loop_set, {"q", "rc"})
        self.assertEqual(lines_map, {"q": [11], "rc": [12]})


class FitnessGraphAndPy39UnitTests(unittest.TestCase):
    """High-kill-rate direct unit tests for quality_gates/fitness_graph.py and fitness_py39.py."""

    def test_graph_type_checking_relative_package_imports_future_and_fanout_boundaries(self) -> None:
        self.assertTrue(fitness_graph._is_type_checking_guard(ast.parse("if TYPE_CHECKING:\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertTrue(fitness_graph._is_type_checking_guard(ast.parse("if typing.TYPE_CHECKING:\n    pass").body[0]))  # type: ignore[arg-type]
        self.assertFalse(fitness_graph._is_type_checking_guard(ast.parse("if typing.OTHER:\n    pass").body[0]))  # type: ignore[arg-type]

        self.assertEqual(fitness_graph._compute_import_candidate("pkg", "sub", 1, is_package=True), "pkg.sub")
        self.assertEqual(fitness_graph._compute_import_candidate("pkg.mod", "sub", 1, is_package=False), "pkg.sub")
        self.assertIsNone(fitness_graph._compute_import_candidate("pkg", "sub", 3, is_package=False))
        self.assertEqual(fitness_graph._compute_import_candidate("pkg.mod", "os", 0, is_package=False), "os")

        self.assertEqual(fitness_graph.find_tarjan_cycles({"selfmod": {"selfmod"}}), [("selfmod",)])
        self.assertEqual(fitness_graph.find_tarjan_cycles({"a": {"b"}, "b": set()}), [])

        leaves = [_parsed_module("VALUE = 1\n", module_name=f"leaf{index}", relative_path=f"leaf{index}.py") for index in range(13)]
        hub_ok = _parsed_module(
            "from __future__ import annotations\n"
            "import sys\n"
            "import typing\n"
            "if typing.TYPE_CHECKING:\n"
            "    import json, re, math, time, errno\n"
            "    def helper():\n"
            "        import copy\n"
            "from . import *\n"
            + "".join(f"import leaf{index}\n" for index in range(12)),
            module_name="hub_ok",
            relative_path="hub_ok.py",
        )
        hub_over = _parsed_module(
            "".join(f"import leaf{index}\n" for index in range(13)) + "import os, sys, json\n",
            module_name="hub_over",
            relative_path="hub_over.py",
        )
        violations, metrics = fitness_graph.evaluate_import_graph(
            [*leaves, hub_ok, hub_over],
            fitness_models.FitnessThresholds(max_internal_fan_out=12, max_total_imports=15),
        )
        ff06_by_sym = {item.symbol_name: item for item in violations if item.rule_id == "FF-06"}
        self.assertNotIn("hub_ok#ce", ff06_by_sym)
        self.assertNotIn("hub_ok#imports", ff06_by_sym)
        self.assertEqual((ff06_by_sym["hub_over#ce"].line_number, ff06_by_sym["hub_over#ce"].actual_value, ff06_by_sym["hub_over#ce"].threshold_value), (1, 13, 12))
        self.assertEqual((ff06_by_sym["hub_over#imports"].line_number, ff06_by_sym["hub_over#imports"].actual_value, ff06_by_sym["hub_over#imports"].threshold_value), (1, 16, 15))
        metric_by_name = {item.module_name: item for item in metrics}
        self.assertEqual(metric_by_name["hub_ok"].efferent_internal, 12)
        self.assertEqual(metric_by_name["hub_ok"].instability, 1.0)
        self.assertEqual(metric_by_name["leaf0"].afferent_internal, 2)
        self.assertEqual(metric_by_name["leaf0"].instability, 0.0)

    def test_graph_relative_ancestors_deepest_known_importfrom_counts_and_cycles(self) -> None:
        self.assertEqual(fitness_graph._compute_import_candidate("a.b.c", "d", 2, is_package=True), "a.b.d")
        self.assertEqual(fitness_graph._compute_import_candidate("a.b", None, 2, is_package=True), "a")
        self.assertEqual(fitness_graph._compute_import_candidate("pkg", "sub", 1, is_package=False), "sub")
        self.assertEqual(fitness_graph._compute_import_candidate("pkg", None, 0, is_package=False), "")

        known = frozenset({"pkg", "pkg.sub"})
        self.assertIsNone(fitness_graph._resolve_deepest_known(None, known))
        self.assertEqual(fitness_graph._resolve_deepest_known("pkg.sub", known), "pkg.sub")
        self.assertEqual(fitness_graph._resolve_deepest_known("pkg.sub.deep.attr", known), "pkg.sub")
        self.assertEqual(fitness_graph._resolve_deepest_known("pkg.unknown", frozenset({"pkg"})), "pkg")
        self.assertIsNone(fitness_graph._resolve_deepest_known("other.mod", known))

        pkg_init = _parsed_module("from . import sub\n", module_name="pkg", relative_path="pkg/__init__.py", is_package=True)
        pkg_sub = _parsed_module(
            "from __future__ import annotations\n"
            "import typing\n"
            "if typing.TYPE_CHECKING:\n"
            "    from ext_type import TypeOnly\n"
            "else:\n"
            "    from leaf_mod import VALUE, EXTRA, THIRD\n"
            "    from os import path\n"
            "    from . import sib_a, sib_b\n",
            module_name="pkg.sub",
            relative_path="pkg/sub.py",
        )
        pkg_sib = _parsed_module("from . import sub\n", module_name="pkg.sib", relative_path="pkg/sib.py")
        ext_user = _parsed_module("import pkg.sub\n", module_name="ext_user", relative_path="ext_user.py")
        leaf_mod = _parsed_module("VALUE = 1\n", module_name="leaf_mod", relative_path="leaf_mod.py")
        edges_sub, unique_sub = fitness_graph._collect_module_imports(pkg_sub, frozenset({"pkg", "pkg.sub", "leaf_mod"}))
        self.assertEqual(unique_sub, 5)
        self.assertEqual(edges_sub[fitness_models.ImportLayer.RUNTIME_TOPLEVEL], {"leaf_mod", "pkg"})

        edges_ext, _ = fitness_graph._collect_module_imports(ext_user, frozenset({"pkg", "pkg.sub", "ext_user"}))
        self.assertEqual(edges_ext[fitness_models.ImportLayer.RUNTIME_TOPLEVEL], {"pkg.sub", "pkg"})
        edges_sib, _ = fitness_graph._collect_module_imports(pkg_sib, frozenset({"pkg", "pkg.sub", "pkg.sib"}))
        self.assertEqual(edges_sib[fitness_models.ImportLayer.RUNTIME_TOPLEVEL], {"pkg.sub"})
        edges_attr, _ = fitness_graph._collect_module_imports(
            _parsed_module("from . import ATTR\n", module_name="pkg.sib", relative_path="pkg/sib.py"),
            frozenset({"pkg", "pkg.sub", "pkg.sib"}),
        )
        self.assertEqual(edges_attr[fitness_models.ImportLayer.RUNTIME_TOPLEVEL], {"pkg"})
        self.assertIsNotNone(pkg_init)
        self.assertIsNotNone(leaf_mod)

    def test_graph_fractional_instability_and_three_layer_tarjan_cycles(self) -> None:
        frac_mods = [
            _parsed_module("import leaf\n", module_name="mid", relative_path="mid.py"),
            _parsed_module("import mid\n", module_name="top1", relative_path="top1.py"),
            _parsed_module("import mid\n", module_name="top2", relative_path="top2.py"),
            _parsed_module("X = 1\n", module_name="leaf", relative_path="leaf.py"),
            _parsed_module("Y = 2\n", module_name="isolated", relative_path="isolated.py"),
        ]
        _, frac_metrics = fitness_graph.evaluate_import_graph(frac_mods, fitness_models.FitnessThresholds())
        frac_by_name = {item.module_name: item for item in frac_metrics}
        self.assertEqual(frac_by_name["mid"].instability, 0.333)
        self.assertEqual(frac_by_name["top1"].instability, 1.0)
        self.assertEqual(frac_by_name["isolated"].instability, 0.0)

        cycle_mods = [
            _parsed_module("import rt_b\n", module_name="rt_a", relative_path="rt_a.py"),
            _parsed_module("import rt_a\n", module_name="rt_b", relative_path="rt_b.py"),
            _parsed_module("def f():\n    import lz_b\n", module_name="lz_a", relative_path="lz_a.py"),
            _parsed_module("import lz_a\n", module_name="lz_b", relative_path="lz_b.py"),
            _parsed_module("if TYPE_CHECKING:\n    import tc_b\n", module_name="tc_a", relative_path="tc_a.py"),
            _parsed_module("import tc_a\n", module_name="tc_b", relative_path="tc_b.py"),
        ]
        cycle_viols, _ = fitness_graph.evaluate_import_graph(cycle_mods, fitness_models.FitnessThresholds())
        cycle_by_sym = {item.symbol_name: item for item in cycle_viols}
        rt_v = cycle_by_sym["runtime:rt_a -> rt_b"]
        lz_v = cycle_by_sym["lazy:lz_a -> lz_b"]
        tc_v = cycle_by_sym["type_checking:tc_a -> tc_b"]
        self.assertEqual((rt_v.severity, rt_v.line_number, rt_v.actual_value, rt_v.threshold_value), ("MUST", 1, 2, 0))
        self.assertEqual((lz_v.severity, lz_v.line_number, lz_v.actual_value, lz_v.threshold_value), ("SHOULD", 1, 2, 0))
        self.assertEqual((tc_v.severity, tc_v.line_number, tc_v.actual_value, tc_v.threshold_value), ("SHOULD", 1, 2, 0))
        self.assertNotIn("lazy:rt_a -> rt_b", cycle_by_sym)
        self.assertNotIn("type_checking:rt_a -> rt_b", cycle_by_sym)

    def test_py39_guards_annassign_union_dataclass_kwargs_and_annotations(self) -> None:
        guarded_source = (
            "from __future__ import annotations\n"
            "import sys, typing\n"
            "from dataclasses import dataclass\n"
            "try:\n"
            "    import tomllib\n"
            "except ImportError:\n"
            "    tomllib = None\n"
            "try:\n"
            "    from datetime import UTC\n"
            "except (ImportError, AttributeError):\n"
            "    UTC = None\n"
            "try:\n"
            "    from itertools import pairwise\n"
            "except:\n"
            "    pairwise = None\n"
            "if typing.TYPE_CHECKING:\n"
            "    from typing import Self\n"
            "if sys.version_info < (3, 10):\n"
            "    pass\n"
            "else:\n"
            "    from enum import StrEnum\n"
            "@dataclass(frozen=True)\n"
            "class Safe:\n"
            "    item: int | str\n"
            "mask = 1 | 2\n"
        )
        self.assertEqual(fitness_py39.evaluate_py39_compat(_parsed_module(guarded_source)), [])

        unguarded_source = (
            "import dataclasses, datetime, typing\n"
            "try:\n"
            "    import tomllib\n"
            "except ValueError:\n"
            "    tomllib = None\n"
            "@dataclasses.dataclass(slots=True, kw_only=True)\n"
            "class Bad:\n"
            "    field: int | str = int | str\n"
            "Alias: object = list[int] | None\n"
            "def fn_bad(arg: int | str) -> int | None:\n"
            "    now = datetime.UTC\n"
            "    check = issubclass(int, int | str)\n"
            "    return None if (now and check and typing.Self) else 1\n"
        )
        violations = fitness_py39.evaluate_py39_compat(_parsed_module(unguarded_source))
        self.assertTrue(all((item.actual_value, item.threshold_value) == (1, 0) for item in violations))
        symbols = {item.symbol_name for item in violations}
        for expected in (
            "import:tomllib",
            "dataclass(slots)",
            "dataclass(kw_only)",
            "PEP604-runtime-alias",
            "PEP604-union",
            "datetime.UTC",
            "typing.Self",
            "issubclass(PEP604-union)",
        ):
            self.assertIn(expected, symbols)

        # Explicitly test with future annotations: AnnAssign runtime union MUST still trigger FF-07
        future_ann_alias = "from __future__ import annotations\nAlias: object = int | str\n"
        future_viols = fitness_py39.evaluate_py39_compat(_parsed_module(future_ann_alias))
        self.assertEqual([item.symbol_name for item in future_viols], ["PEP604-runtime-alias"])

    def test_py39_version_guards_and_try_tuples(self) -> None:
        bad_try_tuple = "try:\n    import tomllib\nexcept (ValueError, KeyError):\n    tomllib = None\n"
        self.assertEqual([item.symbol_name for item in fitness_py39.evaluate_py39_compat(_parsed_module(bad_try_tuple))], ["import:tomllib"])

        try_outside = (
            "try:\n    import tomllib\nexcept ImportError:\n    from enum import StrEnum\n"
            "else:\n    from itertools import pairwise\nfinally:\n    from datetime import UTC\n"
        )
        self.assertEqual(
            [item.symbol_name for item in fitness_py39.evaluate_py39_compat(_parsed_module(try_outside))],
            ["from:enum.StrEnum", "from:itertools.pairwise", "from:datetime.UTC"],
        )

        self.assertEqual(fitness_py39.evaluate_py39_compat(_parsed_module("import sys\nif sys.version_info >= (3, 10):\n    import tomllib\n")), [])
        self.assertEqual(fitness_py39.evaluate_py39_compat(_parsed_module("import sys\nif sys.version_info > (3, 10):\n    import tomllib\n")), [])
        self.assertEqual(
            [item.symbol_name for item in fitness_py39.evaluate_py39_compat(_parsed_module("import sys\nif sys.version_info <= (3, 10):\n    import tomllib\nelse:\n    from enum import StrEnum\n"))],
            ["import:tomllib"],
        )
        self.assertEqual(fitness_py39.evaluate_py39_compat(_parsed_module("if TYPE_CHECKING:\n    from typing import Self\n")), [])
        self.assertEqual(
            [item.symbol_name for item in fitness_py39.evaluate_py39_compat(_parsed_module("if OTHER_FLAG:\n    import tomllib\n"))],
            ["import:tomllib"],
        )
        for non_guard_if in (
            "if flag:\n    pass\n",
            "if other.version_info >= (3, 10):\n    pass\n",
            "if sys.version_info >= (3,):\n    pass\n",
            "if sys.version_info == (3, 10):\n    pass\n",
            "if sys.version_info > (3, 9):\n    pass\n",
        ):
            self.assertIsNone(fitness_py39._version_guard_branch(ast.parse(non_guard_if).body[0], (3, 9)))  # type: ignore[arg-type]

        for unguarded_version_src in (
            "import sys\nif sys.version_info > (3, 9):\n    import tomllib\n",
            "import sys\nif sys.version_info == (3, 10):\n    import tomllib\n",
            "import sys\nif sys.version_info >= (3,):\n    import tomllib\n",
            "import sys\nif sys.version_info >= (True, 10):\n    import tomllib\n",
            "import sys\nif sys.version_info >= (3, False):\n    import tomllib\n",
            "import sys\nif sys.version_info >= ('3', 10):\n    import tomllib\n",
            "import sys\nif sys.version_info >= (3, 10) > (3, 9):\n    import tomllib\n",
            "if other.version_info >= (3, 10):\n    import tomllib\n",
            "import sys\nif sys.platform >= (3, 10):\n    import tomllib\n",
            "import typing\nif typing.OTHER:\n    import tomllib\n",
        ):
            found_viols = fitness_py39.evaluate_py39_compat(_parsed_module(unguarded_version_src))
            self.assertEqual([item.symbol_name for item in found_viols], ["import:tomllib"], msg=unguarded_version_src)
            self.assertTrue(all((item.actual_value, item.threshold_value) == (1, 0) for item in found_viols))

        self.assertEqual(
            [item.symbol_name for item in fitness_py39.evaluate_py39_compat(_parsed_module("import sys\nif sys.version_info >= (3, 10):\n    import tomllib\n"), target_version=(3, 10))],
            ["import:tomllib"],
        )

    def test_py39_split_unions_calls_and_compile_time_syntax(self) -> None:
        # Split runtime type union operand checks (no fault-masking set assertions)
        for union_src, expected_syms in (
            ("Alias = list[int] | None\n", ["PEP604-runtime-alias"]),
            ("Alias = int | str | bytes\n", ["PEP604-runtime-alias"]),
            ("Alias = list[int] | dict[str, int]\n", ["PEP604-runtime-alias"]),
            ("Alias = custom[int] | None\n", []),
            ("Alias = 1 | None\n", []),
            ("Alias = int | custom_var\n", []),
            ("from dataclasses import dataclass\n@dataclass(match_args=False)\nclass A:\n    x: int\n", ["dataclass(match_args)"]),
            ("result = zip([1], [2], strict=True)\n", ["zip(strict)"]),
            ("result = zip([1], [2])\n", []),
            ("result = helper.zip([1], [2], strict=True)\n", []),
            ("ok = isinstance(value, int | str)\n", ["isinstance(PEP604-union)"]),
            ("ok = isinstance(value)\n", []),
            ("from tomllib import loads\n", ["from:tomllib.loads"]),
            ("from typing import Any\nfrom . import sibling\n", []),
        ):
            union_viols = fitness_py39.evaluate_py39_compat(_parsed_module(union_src))
            self.assertEqual([item.symbol_name for item in union_viols], expected_syms, msg=union_src)
            self.assertTrue(all((item.actual_value, item.threshold_value) == (1, 0) for item in union_viols))

        syntax_viols: list[fitness_models.FitnessViolation] = []
        for cls_name, line_no in (("Match", 2), ("TryStar", 3), ("TypeAlias", 4)):
            fake_node = type(cls_name, (ast.AST,), {"lineno": line_no})()
            fitness_py39._check_py39_compile_time_syntax("syn.py", fake_node, syntax_viols)
        self.assertEqual(
            [(item.symbol_name, item.line_number, item.actual_value, item.threshold_value) for item in syntax_viols],
            [("match", 2, 1, 0), ("try-star", 3, 1, 0), ("type-alias", 4, 1, 0)],
        )
        if sys.version_info >= (3, 12):
            real_syntax = "import sys\nif sys.version_info >= (3, 12):\n    type MyInt = int\n    match 1:\n        case 1:\n            pass\n    try:\n        pass\n    except* ValueError:\n        pass\n"
            real_viols = fitness_py39.evaluate_py39_compat(_parsed_module(real_syntax))
            self.assertEqual({item.symbol_name for item in real_viols}, {"type-alias", "match", "try-star"})


if __name__ == "__main__":
    unittest.main()
