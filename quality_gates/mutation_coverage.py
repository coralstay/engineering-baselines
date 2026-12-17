# ---
# title: quality-gates-mutation-coverage
# description: 순수 stdlib sys.settrace/threading.settrace 기반 커버리지 가이드 라인 수집기 및 테스트 명령 플래그 파서
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 1,119줄 단일 mutation.py에서 커버리지 추적(Phase 1) 및 인터프리터 플래그(-O/-OO) 파싱 책임을 분리해
#   단일 책임 원칙과 취소 가능한 격리 실행을 보장한다.
#   참고 도서: 리팩터링 2판(Split Phase · Extract Module), 클린 소프트웨어(SRP).
#   참고 논문·표준: Papadakis et al. 2019 "Mutation Testing Advances", Python sys.settrace Docs.
# [동작] 입력: 저장소 루트, 대상 파일 목록, Python 실행파일, 테스트 명령, 타임아웃, 선택적 CancellationToken →
#   처리: 인터프리터 플래그 분리 및 -O/-OO optimize 레벨 추출, sys.path 보정 sys.settrace 격리 실행 →
#   출력: 대상 파일별 실행된 라인 번호 frozenset 매핑
# [확인] tests/test_quality_gates_mutation.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 부모 프로세스 sys.settrace는 서브프로세스 내부 실행 라인을 추적하지 않으며, 서브프로세스 CLI는 --no-coverage-guided를 사용한다.

from __future__ import annotations

import json
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from quality_gates.shared import CancellationToken, run_isolated_command

_PYTHON_NO_ARG_FLAGS = frozenset({"-b", "-B", "-d", "-E", "-i", "-I", "-O", "-OO", "-P", "-q", "-s", "-S", "-u", "-v"})
_PYTHON_NO_ARG_FLAG_CHARS = frozenset("bBdEiIOPqsSuv")
_PYTHON_VALUE_FLAGS = frozenset({"-W", "-X"})
_METAPATH_INCOMPATIBLE_FLAG_CHARS = frozenset("IES")


def _is_combined_no_arg_flag(token: str) -> bool:
    if len(token) < 2 or not token.startswith("-") or token.startswith("--"):
        return False
    return all(char in _PYTHON_NO_ARG_FLAG_CHARS for char in token[1:])


def split_python_test_command(test_command: Sequence[str]) -> tuple[list[str], list[str]]:
    """Separate Python interpreter flags preceding -m/-c/script from execution target args."""
    interpreter_flags: list[str] = []
    cursor = 0
    total = len(test_command)
    while cursor < total:
        token = test_command[cursor]
        if token in ("-m", "-c"):
            return interpreter_flags, list(test_command[cursor:])
        if token in _PYTHON_NO_ARG_FLAGS or _is_combined_no_arg_flag(token):
            if token != "-B":
                interpreter_flags.append(token)
            cursor += 1
            continue
        if token in _PYTHON_VALUE_FLAGS and cursor + 1 < total:
            interpreter_flags.extend((token, test_command[cursor + 1]))
            cursor += 2
            continue
        if token.startswith(("-W", "-X")) and len(token) > 2:
            interpreter_flags.append(token)
            cursor += 1
            continue
        return interpreter_flags, list(test_command[cursor:])
    return interpreter_flags, []


def validate_metapath_test_command(test_command: Sequence[str]) -> None:
    """Fail fast when test_command uses -I/-E/-S flags that disable PYTHONPATH or sitecustomize."""
    interpreter_flags, _ = split_python_test_command(test_command)
    cursor = 0
    while cursor < len(interpreter_flags):
        flag = interpreter_flags[cursor]
        if flag in _PYTHON_VALUE_FLAGS:
            cursor += 2
            continue
        if not flag.startswith(("-W", "-X")) and any(
            char in _METAPATH_INCOMPATIBLE_FLAG_CHARS for char in flag[1:]
        ):
            raise ValueError(
                f"MetaPathImportSandbox is incompatible with Python flag {flag!r} "
                "(-I/-E/-S disable PYTHONPATH/sitecustomize); use --sandbox shadow"
            )
        cursor += 1


def extract_optimize_level(test_command: Sequence[str]) -> int:
    """Derive Python bytecode optimize level (0, 1, or 2) from interpreter flags in test_command."""
    interpreter_flags, _ = split_python_test_command(test_command)
    level = 0
    cursor = 0
    while cursor < len(interpreter_flags):
        flag = interpreter_flags[cursor]
        if flag in _PYTHON_VALUE_FLAGS:
            cursor += 2
            continue
        if not flag.startswith(("-W", "-X")):
            opt_count = flag[1:].count("O")
            if opt_count >= 2:
                level = 2
            elif opt_count == 1:
                level = max(level, 1)
        cursor += 1
    return level


def _write_coverage_tracer(
    runner_file: Path,
    resolved_targets: Mapping[str, Path],
    output_file: Path,
    target_args: Sequence[str],
) -> None:
    target_map = {abs_path: str(rel_path) for abs_path, rel_path in resolved_targets.items()}
    script = (
        "import json, os, runpy, sys, threading\n"
        "_CWD = os.getcwd()\n"
        "if _CWD not in sys.path:\n"
        "    sys.path.insert(0, _CWD)\n"
        f"_TARGETS = {target_map!r}\n"
        f"_OUT = {str(output_file)!r}\n"
        "_HIT = {rel: set() for rel in _TARGETS.values()}\n"
        "_CACHE = {}\n"
        "def _make_line_tracer(rel):\n"
        "    bucket = _HIT[rel]\n"
        "    def _line_tracer(frame, event, arg):\n"
        "        if event == 'line':\n"
        "            bucket.add(frame.f_lineno)\n"
        "        return _line_tracer\n"
        "    return _line_tracer\n"
        "_TRACERS = {rel: _make_line_tracer(rel) for rel in _TARGETS.values()}\n"
        "def _tracer(frame, event, arg):\n"
        "    if event == 'call':\n"
        "        fname = frame.f_code.co_filename\n"
        "        cached = _CACHE.get(fname, False)\n"
        "        if cached is False:\n"
        "            rel = _TARGETS.get(os.path.realpath(fname))\n"
        "            cached = _TRACERS.get(rel) if rel is not None else None\n"
        "            _CACHE[fname] = cached\n"
        "        return cached\n"
        "    return None\n"
        "def _flush_coverage():\n"
        "    with open(_OUT, 'w', encoding='utf-8') as handle:\n"
        "        json.dump({key: sorted(val) for key, val in _HIT.items()}, handle)\n"
        "sys.settrace(_tracer)\n"
        "threading.settrace(_tracer)\n"
        f"args = {list(target_args)!r}\n"
        "try:\n"
        "    if len(args) >= 2 and args[0] == '-m':\n"
        "        sys.argv = [args[1], *args[2:]]\n"
        "        runpy.run_module(args[1], run_name='__main__', alter_sys=True)\n"
        "    elif len(args) >= 2 and args[0] == '-c':\n"
        "        sys.argv = ['-c', *args[2:]]\n"
        "        exec(compile(args[1], '<string>', 'exec'), {'__name__': '__main__'})\n"
        "    else:\n"
        "        sys.argv = list(args)\n"
        "        runpy.run_path(args[0], run_name='__main__')\n"
        "except SystemExit as exit_exc:\n"
        "    raw_code = exit_exc.code\n"
        "    code = 0 if raw_code is None else (raw_code if isinstance(raw_code, int) else 1)\n"
        "    _flush_coverage()\n"
        "    sys.exit(code)\n"
        "finally:\n"
        "    sys.settrace(None)\n"
        "    threading.settrace(None)\n"
        "_flush_coverage()\n"
    )
    runner_file.write_text(script, encoding="utf-8")


def collect_covered_lines(
    repo_root: Path,
    target_files: Sequence[Path],
    python_executable: str,
    test_command: Sequence[str],
    timeout_seconds: float,
    *,
    cancel_event: CancellationToken | None = None,
) -> dict[Path, frozenset[int]]:
    """Collect executed line numbers per target file using pure stdlib sys.settrace (Phase 1)."""
    interpreter_flags, target_args = split_python_test_command(test_command)
    if not target_args:
        raise RuntimeError("Coverage tracing requires a non-empty test command target")
    resolved_targets = {str((repo_root / file_path).resolve()): file_path for file_path in target_files}
    with tempfile.TemporaryDirectory(prefix="mut_cov_") as cov_dir:
        output_file = Path(cov_dir) / "covered.json"
        runner_file = Path(cov_dir) / "trace_runner.py"
        _write_coverage_tracer(runner_file, resolved_targets, output_file, target_args)
        execution = run_isolated_command(
            [python_executable, "-B", *interpreter_flags, str(runner_file)],
            cwd=repo_root,
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
        )
        if execution.exit_code != 0 or not output_file.is_file():
            detail = execution.stderr.strip() or execution.error or f"exit {execution.exit_code}"
            raise RuntimeError(f"Coverage-guided tracing failed (exit {execution.exit_code}): {detail[:300]}")
        raw_map = json.loads(output_file.read_text(encoding="utf-8"))
        return {Path(rel_path): frozenset(int(line) for line in lines) for rel_path, lines in raw_map.items()}
