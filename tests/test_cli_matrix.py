# ---
# title: test-cli-matrix
# description: cli-matrix 파이프 파서·트랜스크립트 수집기·스냅샷 SHA-256 검증·루브릭 채점·CLI-09 파이프 계약 단위 테스트
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-18'
# updated_date: '2026-12-18'
# ---
# [왜] AI로 개발하기 실험 2의 핵심 계측 도구인 cli-matrix가 Antigravity·Claude 트랜스크립트,
#   복합 셸 파이프, SHA-256 변조 탐지, 루브릭 채점 및 CLI-01~CLI-09 계약을 결정론적으로 지키는지 검증한다.
# [동작] 입력: 합성 트랜스크립트·복합 파이프·변조 스냅샷·닫힌 파이프 → 처리: 단위 호출 및 서브프로세스 실행 →
#   출력: 전 케이스 단언 통과.
# [확인] python3 -B -m unittest tests/test_cli_matrix.py -v, ruff check, arch-fitness.py --strict 통과.
# [한계] 실제 사용자 세션 로그는 별도 도그푸딩 실행으로 검증하며 본 스위트는 격리 임시 디렉터리만 사용한다.

"""Unit and black-box contract tests for cli-matrix."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cli_matrix import DEFAULT_CATALOG_PATH  # noqa: E402
from cli_matrix.collector import collect_turns_from_transcript  # noqa: E402
from cli_matrix.parser import (  # noqa: E402
    classify_pipeline_stages,
    load_catalog_index,
    parse_shell_pipelines,
)
from cli_matrix.snapshot import (  # noqa: E402
    build_execution_matrix,
    build_turn_snapshot,
    evaluate_rubric_from_snapshots,
    load_snapshots_from_text,
    write_snapshots_ndjson,
)

CLI_MATRIX_SCRIPT = REPO_ROOT / "cli-matrix.py"


class TestCliMatrix(unittest.TestCase):
    """Verify parser, collectors, snapshot integrity, rubric scoring, and pipe contracts."""

    def setUp(self) -> None:
        self.catalog = load_catalog_index(DEFAULT_CATALOG_PATH)

    def test_01_shell_pipeline_parser_and_three_tier_classification(self) -> None:
        raw = (
            '"NO_COLOR=1 ~/githubs/bin/cli-catalog list --kind self --format ndjson '
            '| head -n 5 | jq \'.cmd\' 2>/dev/null && /usr/bin/custom_rogue --run"'
        )
        pipelines = parse_shell_pipelines(raw)
        self.assertEqual(pipelines, [["cli-catalog", "head", "jq"], ["custom_rogue"]])
        first = classify_pipeline_stages(pipelines[0], self.catalog)
        self.assertEqual(first["stage_tiers"], {"self": 1, "oss": 1, "builtin": 1, "unregistered": 0})
        self.assertFalse(first["escaped_catalog"])
        second = classify_pipeline_stages(pipelines[1], self.catalog)
        self.assertTrue(second["escaped_catalog"])
        self.assertEqual(second["unregistered_tools"], ["custom_rogue"])

    def test_02_heredoc_and_unclosed_quote_fallback_never_crash(self) -> None:
        raw = "python3 - <<'PY'\nimport sys\nprint('not a shell cmd')\nPY\ncli-audit --version"
        pipelines = parse_shell_pipelines(raw)
        self.assertEqual(pipelines, [["python3"], ["cli-audit"]])
        broken = 'cli-catalog list --json | jq "unclosed'
        fallback = parse_shell_pipelines(broken)
        self.assertEqual(fallback, [["cli-catalog", "jq"]])

    def test_03_antigravity_and_claude_transcript_collectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agy_path = Path(tmp) / "agy.jsonl"
            agy_lines = [
                {"step_index": 0, "type": "USER_INPUT", "created_at": "2026-12-18T00:00:00Z", "content": "hi"},
                {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": '"cli-catalog list --json | jq ."'}},
                    ],
                },
                {"step_index": 2, "type": "GENERIC", "exit_code": 0, "content": "Command exited with code 0."},
                {"step_index": 3, "type": "USER_INPUT", "created_at": "2026-12-18T00:01:00Z", "content": "next"},
                {
                    "step_index": 4,
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "mystery_tool --bad"}}],
                },
                {"step_index": 5, "type": "GENERIC", "exit_code": 1, "content": "Command exited with code 1."},
            ]
            agy_path.write_text("\n".join(json.dumps(x) for x in agy_lines) + "\n", encoding="utf-8")
            agent, turns = collect_turns_from_transcript(agy_path)
            self.assertEqual(agent, "antigravity")
            self.assertEqual(len(turns), 2)
            self.assertEqual(turns[0].events[0].exit_code, 0)
            self.assertEqual(turns[1].events[0].exit_code, 1)

            claude_path = Path(tmp) / "claude.jsonl"
            claude_lines = [
                {"event": "UserPromptSubmit", "timestamp": "2026-12-18T00:00:00Z"},
                {"event": "PostToolUse", "tool": "Bash", "command": "req-lint check SRS.md --json | jq ."},
            ]
            claude_path.write_text("\n".join(json.dumps(x) for x in claude_lines) + "\n", encoding="utf-8")
            c_agent, c_turns = collect_turns_from_transcript(claude_path)
            self.assertEqual(c_agent, "claude")
            self.assertEqual(len(c_turns), 1)
            self.assertIn("req-lint", c_turns[0].events[0].command_line)

    def test_04_snapshot_sha256_integrity_and_rubric_scoring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agy_path = Path(tmp) / "agy.jsonl"
            agy_path.write_text(
                "\n".join([
                    json.dumps({"type": "USER_INPUT", "created_at": "2026-12-18T00:00:00Z"}),
                    json.dumps({
                        "type": "PLANNER_RESPONSE",
                        "tool_calls": [
                            {"name": "run_command", "args": {"CommandLine": "cli-catalog list --json | jq ."}},
                        ],
                    }),
                    json.dumps({"type": "GENERIC", "exit_code": 0}),
                ]) + "\n",
                encoding="utf-8",
            )
            agent, turns = collect_turns_from_transcript(agy_path)
            snaps = [
                build_turn_snapshot(
                    turn,
                    self.catalog,
                    experiment_id="EXP-2",
                    arm="cli-only",
                    task_id="TASK-01",
                    agent=agent,
                    session_id="sess-1",
                )
                for turn in turns
            ]
            out_file = Path(tmp) / "run.ndjson"
            write_snapshots_ndjson(out_file, snaps)
            reloaded = load_snapshots_from_text(out_file.read_text(encoding="utf-8"))
            self.assertEqual(len(reloaded), 1)
            matrix = build_execution_matrix(reloaded)
            self.assertEqual(matrix["catalog_adherence_ratio"], 1.0)
            rubric = evaluate_rubric_from_snapshots(reloaded)
            self.assertEqual(rubric["axes"]["axis_2_catalog_adherence"]["score"], 3)
            self.assertEqual(rubric["axes"]["axis_5_efficiency"]["score"], 3)

            tampered = dict(reloaded[0])
            tampered["turn_index"] = 99
            with self.assertRaises(ValueError):
                load_snapshots_from_text(json.dumps(tampered) + "\n")

    def test_05_cli_pipe_chain_strict_failure_and_sigpipe_141(self) -> None:
        env = {**os.environ, "NO_COLOR": "1"}
        cap = subprocess.run(
            [
                sys.executable,
                "-B",
                str(CLI_MATRIX_SCRIPT),
                "capture",
                "--record-cmd",
                "cli-catalog list --json | jq . && rogue_unlisted_bin --x",
                "--experiment",
                "EXP-2",
                "--arm",
                "cli-only",
                "--format",
                "ndjson",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(cap.returncode, 0, cap.stderr)
        rep = subprocess.run(
            [sys.executable, "-B", str(CLI_MATRIX_SCRIPT), "report", "--from-stdin", "--json"],
            input=cap.stdout,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(rep.returncode, 0, rep.stderr)
        rep_payload = json.loads(rep.stdout)
        self.assertEqual(rep_payload["tool"], "cli-matrix")
        self.assertEqual(rep_payload["summary"]["unregistered_totals"], {"rogue_unlisted_bin": 1})

        rub = subprocess.run(
            [sys.executable, "-B", str(CLI_MATRIX_SCRIPT), "rubric", "--from-stdin", "--strict", "--json"],
            input=cap.stdout,
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(rub.returncode, 1)
        self.assertEqual(json.loads(rub.stdout)["verdict"], "FAIL")

        pipe_proc = subprocess.Popen(
            [sys.executable, "-B", str(CLI_MATRIX_SCRIPT), "schema", "--json"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert pipe_proc.stdout is not None and pipe_proc.stderr is not None
        pipe_proc.stdout.close()
        stderr_bytes = pipe_proc.stderr.read()
        pipe_proc.stderr.close()
        rc = pipe_proc.wait(timeout=5)
        self.assertIn(rc, (141, -13))
        self.assertEqual(stderr_bytes, b"")


if __name__ == "__main__":
    unittest.main()
