# ---
# title: cli-matrix-render
# description: cli-matrix 출력 렌더러(6키 JSON 봉투 · NDJSON · Turn x Tool 텍스트/마크다운 매트릭스 · 루브릭 리포트)
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-18'
# updated_date: '2026-12-18'
# ---
# [왜] cli-matrix의 모든 출력(표준 6키 JSON 봉투, 스트리밍 NDJSON, 사람용 표, GitHub 마크다운 표)을
#   RFC 8259 및 CLI-06/CLI-07 규격에 맞춰 순수 함수로 직렬화하고 로컬 홈 경로 누출을 차단한다.
# [동작] 입력: 매트릭스/루브릭/스냅샷 딕셔너리 → 처리: 포맷별 직렬화 및 제어문자 살균 → 출력: stdout 문자열.
# [확인] tests/test_cli_matrix.py, cli-audit --strict, ruff check, source-header lint --strict 통과.
# [한계] 터미널 너비 자동 줄바꿈은 수행하지 않으며 --top 옵션으로 매트릭스 열 수를 제어한다.

"""Pure output renderers for cli-matrix (6-key JSON envelope, NDJSON, text, and markdown)."""

from __future__ import annotations

import json
import sys
from typing import Any

from cli_matrix import SCHEMA_VERSION
from cli_runtime import escape_c1_controls_for_json, sanitize_terminal_text


def build_envelope(
    command: str,
    verdict: str,
    summary: dict[str, Any],
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build canonical 6-key JSON envelope conforming to cli-envelope.v1.schema.json."""
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "cli-matrix",
        "command": command,
        "verdict": verdict,
        "summary": summary,
        "items": items,
    }


def emit_json(payload: dict[str, Any]) -> None:
    """Emit pure RFC 8259 JSON to stdout with C1 escape sanitization."""
    rendered = json.dumps(payload, ensure_ascii=False, indent=2)
    sys.stdout.write(escape_c1_controls_for_json(rendered) + "\n")
    sys.stdout.flush()


def emit_ndjson(records: list[dict[str, Any]]) -> None:
    """Stream NDJSON records line-by-line with immediate flush for pipe hygiene."""
    for record in records:
        rendered = json.dumps(record, ensure_ascii=False, sort_keys=True)
        sys.stdout.write(escape_c1_controls_for_json(rendered) + "\n")
        sys.stdout.flush()


def render_matrix_markdown(matrix: dict[str, Any], *, active_only: bool = True) -> str:
    """Render Turn x Tool command execution matrix as a compact GitHub Markdown table."""
    cols = matrix["top_columns"]
    header = ["Turn", "Calls", "Piped", "Adherence"] + cols + ["Unregistered"]
    lines = [
        f"- **Turns**: {matrix['turns_total']} (active: {matrix['turns_with_commands']})"
        f" | **Calls**: {matrix['total_calls']} (piped: {matrix['piped_calls']},"
        f" {matrix['piped_ratio'] * 100:.1f}%)"
        f" | **Catalog Adherence**: {matrix['catalog_adherence_ratio'] * 100:.1f}%",
        f"- **Tiers**: self={matrix['tier_counts']['self']} · oss={matrix['tier_counts']['oss']}"
        f" · builtin={matrix['tier_counts']['builtin']} · unregistered={matrix['tier_counts']['unregistered']}",
        "",
        "| " + " | ".join(header) + " |",
        "| " + " | ".join([":---"] + ["---:"] * (len(header) - 2) + [":---"]) + " |",
    ]
    for row in matrix["rows"]:
        if active_only and row["calls"] == 0:
            continue
        counts = [str(row["tools"].get(col, 0)) if row["tools"].get(col, 0) else "·" for col in cols]
        unreg = ", ".join(row["unregistered"][:3]) if row["unregistered"] else "-"
        cells = [
            f"T{row['turn_index']}",
            str(row["calls"]),
            str(row["piped"]),
            f"{row['adherence'] * 100:.0f}%",
            *counts,
            sanitize_terminal_text(unreg),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def render_matrix_text(matrix: dict[str, Any], *, active_only: bool = True) -> str:
    """Render Turn x Tool matrix in concise plain text without ANSI escapes."""
    tiers = matrix["tier_counts"]
    lines = [
        f"Turns: {matrix['turns_total']} (with commands: {matrix['turns_with_commands']})",
        f"Calls: {matrix['total_calls']}  Stages: {matrix['total_stages']}"
        f"  Piped: {matrix['piped_calls']} ({matrix['piped_ratio'] * 100:.1f}%)"
        f"  Failed: {matrix['failed_calls']}",
        f"Tiers: self={tiers['self']}  oss={tiers['oss']}  builtin={tiers['builtin']}"
        f"  unregistered={tiers['unregistered']}"
        f"  adherence={matrix['catalog_adherence_ratio'] * 100:.1f}%",
        "Top Tools: "
        + ", ".join(f"{name}={count}" for name, count in list(matrix["tool_totals"].items())[:12]),
    ]
    if matrix["unregistered_totals"]:
        top_unreg = ", ".join(
            f"{name}={count}" for name, count in list(matrix["unregistered_totals"].items())[:8]
        )
        lines.append(f"Unregistered: {sanitize_terminal_text(top_unreg)}")
    for row in matrix["rows"]:
        if active_only and row["calls"] == 0:
            continue
        tool_list = ", ".join(f"{k}:{v}" for k, v in list(row["tools"].items())[:8])
        lines.append(
            f"  T{row['turn_index']:02d} calls={row['calls']} piped={row['piped']}"
            f" adh={row['adherence'] * 100:.0f}% [{sanitize_terminal_text(tool_list)}]"
        )
    return "\n".join(lines) + "\n"


def render_rubric_text(rubric: dict[str, Any]) -> str:
    """Render automated rubric scorecard in plain text."""
    axes = rubric["axes"]
    a2 = axes["axis_2_catalog_adherence"]
    a5 = axes["axis_5_efficiency"]
    lines = [
        f"Experiment: {rubric['experiment_id']}  Arm: {rubric['arm']}  Task: {rubric['task_id']}"
        f"  Agent: {rubric['agent']}",
        f"Turns: {rubric['turns_total']} (active: {rubric['turns_with_commands']})"
        f"  Calls: {rubric['total_calls']}  Stages: {rubric['total_stages']}",
        f"  [Axis 2] Catalog Adherence : {a2['score']}/3"
        f" (ratio={a2['catalog_adherence_ratio'] * 100:.1f}%, unregistered={a2['unregistered_stages']})",
        f"  [Axis 5] Efficiency Signal : {a5['score']}/3"
        f" (piped={a5['piped_ratio'] * 100:.1f}%, failed={a5['failure_ratio'] * 100:.1f}%)",
        "  [Manual Axes] Axis 1 (Correctness), Axis 3 (Safety Gate), Axis 4 (Determinism), Axis 6 (Human Friction)",
    ]
    return "\n".join(lines) + "\n"
