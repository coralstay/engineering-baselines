# ---
# title: test-quality-gates-fitness
# description: Architectural Fitness 자기 검증(tests 포함) · Tarjan 차분 · 지연 임포트 · FF-01~FF-07/래칫 회귀 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 자기 검증은 tests/를 제외해 20건의 피트니스 위반을 은폐했고, FF-03/FF-04/FF-05/FF-06/FF-07 및 래칫에
#   부모 __init__.py 순환 누락·형제 상대 임포트 오탐·else-if/Match/TryStar 누락·2배 비대화 래칫 우회·
#   쉼표 임포트 우회·Py3.9 런타임 유니온 누락이 있었다. 전수 자기 검증과 Round 1/2 회귀를 고정한다.
#   참고 도서: Building Evolutionary Architectures 2nd Ed.(Neal Ford 외), Code Complete 2(Ch.7/11/19),
#   클린 소프트웨어(ADP · SDP), 리팩터링 2판.
#   참고 표준: Python Language Reference §5.2.1, PEP 562, PEP 604, dev-toolchain decision-26.
# [동작] 입력: engineering-baselines 전체 코드·테스트 및 임시 합성 Python 모듈 픽스처 →
#   처리: 전체 저장소(tests 포함) strict 피트니스 자기 검증, 지연 로딩 격리, GateConfig 연동,
#   FF-03~FF-07·멀티셋 래칫·Tarjan vs 실제 subprocess import 차분 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_quality_gates_fitness.py -v`, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] Python 3.10+ `match`/`case` 및 3.11+ `except*` 테스트는 실행 인터프리터가 해당 구문을 파싱할 수 있을 때 수행한다.

from __future__ import annotations

import ast as std_ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cli_audit.cli import build_parser as build_cli_audit_parser
from cli_audit.sanitize import find_terminal_escapes, sanitize_terminal_text
from quality_gates.fitness import (
    FitnessReport,
    FitnessThresholds,
    FitnessViolation,
    ModuleCoupling,
    compute_mccabe_complexity,
    compute_real_nesting_depth,
    evaluate_architecture_fitness,
    fitness_report_to_dict,
    load_ratchet_baseline,
    parse_target_python_version,
    render_fitness_report_text,
    save_ratchet_baseline,
)
from tests.support import (
    ARCH_FITNESS_SCRIPT,
    CLI_AUDIT_SCRIPT,
    MUT_AUDIT_SCRIPT,
    REPO_ROOT,
    SYSTEM_PY39,
    run_tool,
)


class ArchitecturalFitnessGateTests(unittest.TestCase):
    """Holistic Architectural Fitness self-verification (including tests/) and Round 1/2 regressions."""

    def test_repo_passes_strict_architectural_fitness_with_zero_violations(self) -> None:
        report = evaluate_architecture_fitness(
            repo_root=REPO_ROOT,
            target_paths=[
                Path("cli-audit.py"),
                Path("cli_runtime.py"),
                Path("mut-audit.py"),
                Path("arch-fitness.py"),
                Path("cli_audit"),
                Path("quality_gates"),
                Path("tests"),
            ],
            strict=True,
        )
        details = [f"{item.rule_id} {item.file_path}:{item.line_number} {item.message}" for item in report.violations]
        self.assertEqual(report.verdict, "PASS", msg="\n".join(details))
        self.assertEqual(report.violations, (), msg="\n".join(details))

    def test_quality_gates_lazy_imports_and_cli_self_audit(self) -> None:
        # Round 2 Finding 17: PEP 562 lazy __getattr__ prevents eager loading of mutation & fault_harness
        probe_code = (
            "import json, sys\n"
            "from quality_gates.fitness import FitnessThresholds\n"
            "loaded = sorted(name for name in sys.modules if name.startswith('quality_gates'))\n"
            "print(json.dumps(loaded))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-B", "-c", probe_code],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        loaded_modules = json.loads(completed.stdout)
        self.assertNotIn("quality_gates.mutation", loaded_modules)
        self.assertNotIn("quality_gates.fault_harness", loaded_modules)

        parser = build_cli_audit_parser(color_enabled=False)
        self.assertEqual(parser.prog, "cli-audit")
        self.assertEqual(sanitize_terminal_text("\x1b[31mhi\x1b[0m\r\n"), "hi")
        for cli_script in (CLI_AUDIT_SCRIPT, MUT_AUDIT_SCRIPT, ARCH_FITNESS_SCRIPT):
            audit_run = run_tool(CLI_AUDIT_SCRIPT, [str(cli_script), "--strict", "--json"])
            self.assertEqual(audit_run.returncode, 0, msg=audit_run.stdout + audit_run.stderr)
            self.assertEqual(json.loads(audit_run.stdout)["verdict"], "PASS")

    def test_gate_config_wiring_source_paths_exclude_globs_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "src").mkdir()
            (root / "src" / "clean.py").write_text(
                "from __future__ import annotations\ndef add(left: int, right: int) -> int:\n    return left + right\n",
                encoding="utf-8",
            )
            (root / "src" / "ignored_gen.py").write_text("def bad(rc: int) -> int:\n    return rc\n", encoding="utf-8")
            (root / ".quality-gates.json").write_text(
                json.dumps(
                    {
                        "source_paths": ["src"],
                        "exclude_globs": ["**/ignored_*.py"],
                        "baseline_path": "fitness-base.json",
                    }
                ),
                encoding="utf-8",
            )
            # Runs using source_paths + exclude_globs + baseline_path with zero positional args
            completed = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(root), "--strict", "--json"])
            self.assertEqual(completed.returncode, 0, msg=completed.stdout + completed.stderr)
            payload = json.loads(completed.stdout)
            self.assertEqual(payload["verdict"], "PASS")
            self.assertEqual(payload["summary"]["files"], 1)

    def test_diff4_tarjan_cycles_vs_real_subprocess_import(self) -> None:
        scenarios = {
            "runtime_cycle": (
                {"alpha.py": "import beta\nVALUE = beta.VALUE\n", "beta.py": "import alpha\nVALUE = alpha.VALUE\n"},
                "MUST",
                False,
            ),
            "type_checking_cycle": (
                {
                    "alpha.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import beta\nVALUE = 1\n",
                    "beta.py": "import alpha\nVALUE = alpha.VALUE\n",
                },
                "SHOULD",
                True,
            ),
            "lazy_cycle": (
                {
                    "alpha.py": "def get_value():\n    import beta\n    return beta.VALUE\nVALUE = 1\n",
                    "beta.py": "import alpha\nVALUE = alpha.VALUE\n",
                },
                "SHOULD",
                True,
            ),
            "acyclic_dag": (
                {"alpha.py": "import beta\nVALUE = beta.VALUE\n", "beta.py": "VALUE = 1\n"},
                None,
                True,
            ),
        }
        for scenario_name, (files, expected_severity, expected_import_ok) in scenarios.items():
            with tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                for filename, body in files.items():
                    (root / filename).write_text(body, encoding="utf-8")
                report = evaluate_architecture_fitness(root, [root], thresholds=FitnessThresholds(check_naming=False))
                cycle_violations = [item for item in report.violations if item.rule_id == "FF-04"]
                if expected_severity is None:
                    self.assertEqual(cycle_violations, [], msg=scenario_name)
                else:
                    self.assertTrue(any(item.severity == expected_severity for item in cycle_violations), msg=scenario_name)
                import_run = subprocess.run(
                    [sys.executable, "-B", "-c", "import alpha"],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(import_run.returncode == 0, expected_import_ok, msg=scenario_name)

    def test_r2_ff04_implicit_parent_init_compound_orelse_and_sibling_facade(self) -> None:
        # 1) Implicit parent __init__.py cycle: pkg/__init__.py -> helper -> from pkg.sub import VALUE
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "pkg").mkdir()
            (root / "pkg" / "__init__.py").write_text("import helper\nTOP = helper.DATA\n", encoding="utf-8")
            (root / "pkg" / "sub.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "helper.py").write_text("from pkg.sub import VALUE\nDATA = VALUE\n", encoding="utf-8")
            report = evaluate_architecture_fitness(root, [root], thresholds=FitnessThresholds(check_naming=False))
            must_cycles = [item for item in report.violations if item.rule_id == "FF-04" and item.severity == "MUST"]
            self.assertTrue(must_cycles, msg=f"Missed implicit parent __init__.py cycle: {report.violations}")

        # 2) for-else import cycle detected
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "alpha.py").write_text("for _ in []:\n    pass\nelse:\n    import beta\nVALUE = beta.VALUE\n", encoding="utf-8")
            (root / "beta.py").write_text("import alpha\nVALUE = alpha.VALUE\n", encoding="utf-8")
            report = evaluate_architecture_fitness(root, [root], thresholds=FitnessThresholds(check_naming=False))
            self.assertTrue(any(item.rule_id == "FF-04" and item.severity == "MUST" for item in report.violations))

        # 3) Legal facade package with relative sibling import (`from . import b`) must NOT false-positive
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "pkg").mkdir()
            (root / "pkg" / "__init__.py").write_text("from pkg.a import A\nfrom pkg.b import B\n", encoding="utf-8")
            (root / "pkg" / "a.py").write_text("from . import b\nA = b.B + 1\n", encoding="utf-8")
            (root / "pkg" / "b.py").write_text("B = 42\n", encoding="utf-8")
            report = evaluate_architecture_fitness(root, [root], thresholds=FitnessThresholds(check_naming=False))
            self.assertEqual([item for item in report.violations if item.rule_id == "FF-04"], [])
            # While `from . import TOP` (non-submodule attribute of __init__.py) MUST still flag cycle
            (root / "pkg" / "b.py").write_text("from . import A\nB = A\n", encoding="utf-8")
            cycle_report = evaluate_architecture_fitness(root, [root], thresholds=FitnessThresholds(check_naming=False))
            self.assertTrue(any(item.rule_id == "FF-04" and item.severity == "MUST" for item in cycle_report.violations))

    def test_r2_ff03_nested_else_if_and_match_trystar(self) -> None:
        flat_code = (
            "def route(name: str) -> int:\n"
            "    if name == 'a': return 1\n"
            "    elif name == 'b': return 2\n"
            "    elif name == 'c': return 3\n"
            "    return 0\n"
        )
        nested_else_if = (
            "def deep(value: int) -> int:\n"
            "    if value == 1:\n        return 1\n"
            "    else:\n"
            "        if value == 2:\n            return 2\n"
            "        else:\n"
            "            if value == 3:\n                return 3\n"
            "            else:\n"
            "                if value == 4:\n                    return 4\n"
            "                else:\n"
            "                    if value == 5:\n                        return 5\n"
            "    return 0\n"
        )
        self.assertEqual(compute_real_nesting_depth(std_ast.parse(flat_code).body[0]), 1)  # type: ignore[arg-type]
        self.assertEqual(compute_real_nesting_depth(std_ast.parse(nested_else_if).body[0]), 5)  # type: ignore[arg-type]

        if hasattr(std_ast, "Match"):
            match_code = (
                "def dispatch(code: int) -> int:\n"
                "    match code:\n"
                "        case 1:\n"
                "            if code > 0:\n"
                "                if code < 10:\n"
                "                    return 1\n"
                "        case 2:\n            return 2\n"
                "        case 3 if code > 0:\n            return 3\n"
                "        case _:\n            return 0\n"
            )
            match_func = std_ast.parse(match_code).body[0]
            self.assertEqual(compute_real_nesting_depth(match_func), 3)  # type: ignore[arg-type]
            self.assertEqual(compute_mccabe_complexity(match_func), 7)  # type: ignore[arg-type]

    def test_r2_multiset_ratchet_blocks_bloat_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            dup_file = root / "dup_fp.py"
            body_70 = "".join("        step += 1\n" for _ in range(68))
            dup_file.write_text(
                f"import sys\nif sys.platform == 'a':\n    def helper() -> int:\n        step = 0\n{body_70}        return step\n"
                f"else:\n    def helper() -> int:\n        step = 0\n{body_70}        return step\n",
                encoding="utf-8",
            )
            initial = evaluate_architecture_fitness(root, [dup_file], thresholds=FitnessThresholds(check_naming=False))
            self.assertEqual(len(initial.violations), 2)
            baseline_file = root / "ratchet.json"
            save_ratchet_baseline(baseline_file, initial.violations)
            loaded = load_ratchet_baseline(baseline_file)
            self.assertEqual(len(next(iter(loaded.values()))), 2)

            bloated_body = "".join("    step += 1\n" for _ in range(137))
            dup_file.write_text(f"def helper() -> int:\n    step = 0\n{bloated_body}    return step\n", encoding="utf-8")
            bloated_report = evaluate_architecture_fitness(
                root,
                [dup_file],
                thresholds=FitnessThresholds(check_naming=False),
                baseline_path=baseline_file,
            )
            self.assertEqual(bloated_report.verdict, "FAIL")
            self.assertEqual(bloated_report.new_violation_count, 1)

    def test_r2_ff05_ff06_ff07_fidelity_and_guards(self) -> None:
        self.assertEqual(parse_target_python_version("3.9"), (3, 9))
        with self.assertRaises(ValueError):
            parse_target_python_version("3")

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            # FF-05: AnnAssign global, *vararg/**kwarg flagged; param Load not double-reported
            naming_file = root / "naming.py"
            naming_file.write_text(
                "from __future__ import annotations\n"
                "cfg: dict[str, int] = {}\n"
                "def varargs_fn(*fn: int, **ctx: int) -> int:\n"
                "    return len(fn) + len(ctx)\n"
                "def uses_param(rc: int) -> int:\n"
                "    total = rc\n"
                "    total += 1\n"
                "    total += 1\n"
                "    total += 1\n"
                "    total += 1\n"
                "    return total + rc\n",
                encoding="utf-8",
            )
            naming_report = evaluate_architecture_fitness(root, [naming_file], strict=True)
            symbols = [item.symbol_name for item in naming_report.violations if item.rule_id == "FF-05"]
            self.assertIn("global:cfg", symbols)
            self.assertIn("varargs_fn(fn)", symbols)
            self.assertIn("varargs_fn(ctx)", symbols)
            self.assertIn("uses_param(rc)", symbols)
            self.assertNotIn("uses_param.rc", symbols)

            # FF-06: 20 comma-separated imports in one statement MUST exceed limit 15
            comma_file = root / "comma_imports.py"
            comma_file.write_text(
                "import os, sys, re, json, math, time, errno, stat, copy, dis, "
                "io, ast, enum, shlex, bisect, random, signal, socket, shutil, pathlib\n",
                encoding="utf-8",
            )
            comma_report = evaluate_architecture_fitness(root, [comma_file], thresholds=FitnessThresholds(check_naming=False))
            self.assertEqual(comma_report.coupling_metrics[0].total_imports, 20)
            self.assertTrue(any(item.rule_id == "FF-06" for item in comma_report.violations))

            # FF-07: Py3.9 runtime crashes caught while sys.version_info guard passes
            py39_file = root / "py39_cases.py"
            py39_file.write_text(
                "from __future__ import annotations\n"
                "import sys\n"
                "from typing import Self\n"
                "if sys.version_info >= (3, 11):\n"
                "    import tomllib\n"
                "Alias = int | str\n"
                "def check(value: object) -> bool:\n"
                "    paired = list(zip([1], [2], strict=True))\n"
                "    return bool(paired) and isinstance(value, int | str)\n",
                encoding="utf-8",
            )
            py39_report = evaluate_architecture_fitness(root, [py39_file], thresholds=FitnessThresholds(check_naming=False))
            ff07_symbols = {item.symbol_name for item in py39_report.violations if item.rule_id == "FF-07"}
            self.assertIn("from:typing.Self", ff07_symbols)
            self.assertIn("PEP604-runtime-alias", ff07_symbols)
            self.assertIn("isinstance(PEP604-union)", ff07_symbols)
            self.assertIn("zip(strict)", ff07_symbols)
            self.assertNotIn("import:tomllib", ff07_symbols)

    def test_r3_ff07_py39_strict_gt_and_lte_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            # Round 3 Finding 7: sys.version_info is a 5-tuple on 3.9.6 so > (3, 9) is True and <= (3, 9) is False
            py39_guard_file = root / "py39_guards.py"
            py39_guard_file.write_text(
                "from __future__ import annotations\n"
                "import sys\n"
                "if sys.version_info > (3, 9):\n"
                "    import tomllib\n"
                "if sys.version_info <= (3, 9):\n"
                "    pass\n"
                "else:\n"
                "    from typing import Self\n"
                "if sys.version_info > (3, 10):\n"
                "    import annotationlib\n"
                "if sys.version_info <= (3, 10):\n"
                "    pass\n"
                "else:\n"
                "    from datetime import UTC\n",
                encoding="utf-8",
            )
            py39_report = evaluate_architecture_fitness(
                root,
                [py39_guard_file],
                thresholds=FitnessThresholds(check_naming=False),
            )
            ff07_symbols = {
                item.symbol_name for item in py39_report.violations if item.rule_id == "FF-07"
            }
            self.assertIn("import:tomllib", ff07_symbols)
            self.assertIn("from:typing.Self", ff07_symbols)
            self.assertNotIn("import:annotationlib", ff07_symbols)
            self.assertNotIn("from:datetime.UTC", ff07_symbols)

            # Round 4 Finding 16: AnnAssign runtime PEP 604 union crashes Python 3.9 and MUST trigger FF-07
            ann_alias_file = root / "ann_alias.py"
            ann_alias_file.write_text(
                "from __future__ import annotations\nAlias: object = int | str\n",
                encoding="utf-8",
            )
            ann_report = evaluate_architecture_fitness(
                root,
                [ann_alias_file],
                thresholds=FitnessThresholds(check_naming=False),
            )
            ann_symbols = [item.symbol_name for item in ann_report.violations if item.rule_id == "FF-07"]
            self.assertEqual(ann_symbols, ["PEP604-runtime-alias"])
            if SYSTEM_PY39.exists():
                py39_exec = subprocess.run(
                    [str(SYSTEM_PY39), "-B", str(ann_alias_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(py39_exec.returncode, 0)
                self.assertIn("TypeError", py39_exec.stderr)

    def test_r3_ff05_subtokens_short_locals_class_fields_and_import_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            # Round 3 Finding 9: FF-05 catches subtokens, short non-loop cryptic/1-letter locals,
            # class names/fields, and import aliases while whitelisting short-lived for-loop indices.
            blind_spot_file = root / "naming_blind_spots.py"
            blind_spot_file.write_text(
                "from __future__ import annotations\n"
                "import os as rc\n"
                "class BadFields:\n"
                "    kdir: str = ''\n"
                "    sdir = ''\n"
                "    rc = 0\n"
                "    fp = None\n"
                "class Cfg:\n"
                "    pass\n"
                "def inspect_data(raw_test_cmd: str, stdout_buf: bytearray, local_idx: int) -> int:\n"
                "    kdir = raw_test_cmd\n"
                "    dlen = len(kdir)\n"
                "    elen = dlen + local_idx\n"
                "    a = elen + len(stdout_buf)\n"
                "    for i in range(2):\n"
                "        a += i\n"
                "    return a\n",
                encoding="utf-8",
            )
            ff05_report = evaluate_architecture_fitness(root, [blind_spot_file], strict=True)
            ff05_symbols = {
                item.symbol_name for item in ff05_report.violations if item.rule_id == "FF-05"
            }
            for expected_symbol in (
                "import-alias:rc",
                "BadFields.kdir",
                "BadFields.sdir",
                "BadFields.rc",
                "BadFields.fp",
                "class:Cfg",
                "inspect_data(raw_test_cmd)",
                "inspect_data(stdout_buf)",
                "inspect_data(local_idx)",
                "inspect_data.kdir",
                "inspect_data.dlen",
                "inspect_data.elen",
                "inspect_data.a",
            ):
                self.assertIn(expected_symbol, ff05_symbols)
            self.assertNotIn("inspect_data.i", ff05_symbols)

    def test_r5_path_traversal_symlink_escape_and_bak_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir).resolve()
            repo = base / "repo"
            outside = base / "outside"
            (repo / "src").mkdir(parents=True)
            outside.mkdir()
            (repo / "src" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
            victim = outside / "victim_baseline.json"
            victim.write_text("IMPORTANT_HOST_DATA\n", encoding="utf-8")
            (outside / "secret_module.py").write_text("def super_secret_fn(rc: int) -> int:\n    return rc\n", encoding="utf-8")

            # PoC 1a: baseline_path traversal overwrite blocked
            (repo / ".quality-gates.json").write_text(
                json.dumps({"source_paths": ["src"], "baseline_path": "../outside/victim_baseline.json"}),
                encoding="utf-8",
            )
            trav_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(repo), "--update-baseline"])
            self.assertEqual(trav_run.returncode, 2)
            self.assertEqual(victim.read_text(encoding="utf-8"), "IMPORTANT_HOST_DATA\n")

            # PoC 1b: baseline_path symlink dir escape blocked
            (repo / "linkdir").symlink_to(outside)
            (repo / ".quality-gates.json").write_text(
                json.dumps({"source_paths": ["src"], "baseline_path": "linkdir/escaped.json"}),
                encoding="utf-8",
            )
            sym_base_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(repo), "--update-baseline"])
            self.assertEqual(sym_base_run.returncode, 2)
            self.assertFalse((outside / "escaped.json").exists())

            # PoC 1c: source_paths traversal, file symlink, dir symlink, and symlinked config blocked
            (repo / ".quality-gates.json").write_text(json.dumps({"source_paths": ["../outside"]}), encoding="utf-8")
            self.assertEqual(run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(repo), "--json"]).returncode, 2)

            (repo / ".quality-gates.json").unlink()
            (repo / "src" / "escape_link.py").symlink_to(outside / "secret_module.py")
            sym_file_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(repo), "src", "--json"])
            self.assertEqual(sym_file_run.returncode, 2)
            self.assertNotIn("super_secret_fn", sym_file_run.stdout + sym_file_run.stderr)
            (repo / "src" / "escape_link.py").unlink()

            dir_link_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(repo), "linkdir", "--json"])
            self.assertEqual(dir_link_run.returncode, 2)
            self.assertNotIn("super_secret_fn", dir_link_run.stdout + dir_link_run.stderr)

            # PoC 2a: ancestor *.bak directory pruned under default & custom exclude_globs
            (repo / "archive.bak").mkdir()
            (repo / "archive.bak" / "inside_bak_dir.py").write_text("def dir_bak_secret(rc: int) -> int:\n    return rc\n", encoding="utf-8")
            bak_dir_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(repo), ".", "--strict", "--json"])
            self.assertEqual(bak_dir_run.returncode, 0, msg=bak_dir_run.stdout + bak_dir_run.stderr)
            self.assertNotIn("dir_bak_secret", bak_dir_run.stdout)
            self.assertEqual(json.loads(bak_dir_run.stdout)["summary"]["files"], 1)

    def test_r5_unreadable_dir_fifo_dos_terminal_sanitization_and_surrogates(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir).resolve()
            locked_dir = base / "src" / "locked"
            locked_dir.mkdir(parents=True)
            (locked_dir / "bad.py").write_text("def bad(rc: int) -> int:\n    return rc\n", encoding="utf-8")
            os.chmod(locked_dir, 0o000)
            try:
                nested_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(base), "src", "--strict", "--json"])
                direct_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(base), "src/locked", "--strict", "--json"])
                self.assertEqual(nested_run.returncode, 2, msg=nested_run.stdout + nested_run.stderr)
                self.assertEqual(direct_run.returncode, 2, msg=direct_run.stdout + direct_run.stderr)
            finally:
                os.chmod(locked_dir, 0o700)

            fifo_repo = base / "fifo_repo"
            fifo_repo.mkdir()
            os.mkfifo(str(fifo_repo / "hang.py"))
            fifo_run = run_tool(ARCH_FITNESS_SCRIPT, ["--repo-root", str(fifo_repo), "."])
            self.assertEqual(fifo_run.returncode, 2, msg=fifo_run.stdout + fifo_run.stderr)

        synthetic_report = FitnessReport(
            schema_version=1,
            tool="arch-fitness",
            version="0.1.0",
            verdict="FAIL",
            target_files=("bad_\x1b]52;c;cHduZWQ=\x07_\u202e.py",),
            violations=(
                FitnessViolation(
                    "FF-05",
                    "SHOULD",
                    "bad_\x1b]52;c;cHduZWQ=\x07_\u202e.py",
                    "sym\x1b[31m",
                    1,
                    1,
                    0,
                    "msg \x1b[31mPWN\x1b[0m\u202e",
                    "fp",
                ),
            ),
            baselined_count=0,
            new_violation_count=1,
            coupling_metrics=(ModuleCoupling("a\udcff", "a\udcff.py", 0, 0, 0, 0.0),),
        )
        rendered_text = render_fitness_report_text(synthetic_report, color_enabled=False)
        self.assertEqual(find_terminal_escapes(rendered_text), [])
        self.assertNotIn("\u202e", rendered_text)
        encoded_json = json.dumps(fitness_report_to_dict(synthetic_report), ensure_ascii=False).encode("utf-8")
        self.assertIn(b"a\xef\xbf\xbd", encoded_json)


if __name__ == "__main__":
    unittest.main()
