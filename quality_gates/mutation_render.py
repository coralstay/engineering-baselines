# ---
# title: quality-gates-mutation-render
# description: MutationReport JSON 직렬화(schema_version=1) 및 NO_COLOR 텍스트 렌더러(서브프로세스 CLI 힌트 포함)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 변이 테스트 엔진과 프레젠테이션 계층을 분리하고, 기존 렌더러의 원시 ANSI/OSC 52/BiDi 누출(CWE-150)과
#   JSON 직렬화의 mutant_id·description 단독 서로게이트 크래시(RFC 8259 §8.1)를 cli_runtime 공유 커널로 차단한다.
#   또한 커버된 변이가 0건일 때 `--no-coverage-guided` 재실행 안내(AE-04)를 출력한다.
#   참고 도서: 엔터프라이즈 애플리케이션 아키텍처 패턴(Presentation 분리), 클린 소프트웨어(SRP), 굳코드 배드코드(일관된 출력 살균),
#   실용주의 프로그래머(DRY), 리팩터링 2판(Extract Module).
#   참고 표준: MITRE CWE-150 (https://cwe.mitre.org/data/definitions/150.html), RFC 8259 §8.1, RFC 3629 §10,
#   OWASP ASVS v5.0 V1.2, no-color.org, docs/cli-standards/02-agent-ergonomic-cli-spec.md (AE-01, AE-04).
# [동작] 입력: MutationReport 및 color_enabled 불리언 →
#   처리: 서로게이트 살균 기반 schema_version=1 dict 조립 또는 NO_COLOR 준수 텍스트 및 생존 변이/미커버 힌트 렌더링 →
#   출력: 결정론적 JSON dict 또는 터미널 안전 요약 텍스트
# [확인] tests/test_quality_gates_mutation.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] JSON 스키마 v1 호환을 위해 최상위 키 집합과 summary/survivors 구조를 유지한다.

from __future__ import annotations

from quality_gates.mutation_models import MutantStatus, MutationReport
from quality_gates.shared import (
    apply_ansi_style,
    sanitize_terminal_text,
    sanitize_utf8_surrogates,
)


def mutation_report_to_dict(report: MutationReport) -> dict[str, object]:
    """Serialize MutationReport into deterministic schema_version=1 JSON dict (AE-01)."""
    survivor_items = [
        {
            "mutant_id": sanitize_utf8_surrogates(outcome.candidate.mutant_id),
            "path": sanitize_utf8_surrogates(outcome.candidate.file_path),
            "file_path": sanitize_utf8_surrogates(outcome.candidate.file_path),
            "line_number": outcome.candidate.line_number,
            "operator": sanitize_utf8_surrogates(outcome.candidate.operator_name),
            "description": sanitize_utf8_surrogates(outcome.candidate.description),
            "diff": sanitize_utf8_surrogates(outcome.candidate.unified_diff_line),
        }
        for outcome in report.outcomes
        if outcome.status == MutantStatus.SURVIVED.value
    ]
    return {
        "schema_version": report.schema_version,
        "tool": report.tool,
        "command": "mut-audit",
        "version": report.version,
        "verdict": sanitize_utf8_surrogates(report.verdict),
        "min_score_percent": report.min_score_percent,
        "target_files": [sanitize_utf8_surrogates(item) for item in report.target_files],
        "baseline_duration_seconds": report.baseline_duration_seconds,
        "summary": {
            "total_candidates": report.total_candidates,
            "killed": report.killed_count,
            "timeout": report.timeout_count,
            "survived": report.survived_count,
            "equivalent": report.equivalent_count,
            "uncovered_skip": report.uncovered_count,
            "error": report.error_count,
            "mutation_score_percent": report.mutation_score_percent,
        },
        "items": survivor_items,
        "survivors": survivor_items,
    }


def render_mutation_report_text(report: MutationReport, color_enabled: bool) -> str:
    """Render MutationReport into a NO_COLOR-compliant summary with survivor diffs and coverage hints."""
    score_color = "32" if report.mutation_score_percent >= 85.0 else "33" if report.mutation_score_percent >= 70.0 else "31"
    score_badge = apply_ansi_style(f"{report.mutation_score_percent:.2f}%", score_color, color_enabled)
    score_line = (
        f"Mutation Score: {score_badge} "
        f"(killed={report.killed_count}, timeout={report.timeout_count}, survived={report.survived_count}, "
        f"equivalent={report.equivalent_count}, uncovered={report.uncovered_count}, error={report.error_count})"
    )
    safe_targets = ", ".join(sanitize_terminal_text(target) for target in report.target_files)
    lines = [
        score_line,
        f"Targets: {safe_targets} (baseline={report.baseline_duration_seconds:.2f}s)",
    ]
    covered_evaluated = report.killed_count + report.timeout_count + report.survived_count
    if report.uncovered_count > 0 and covered_evaluated == 0:
        lines.append(
            "  Hint: 0 covered mutants detected (common for subprocess-tested CLIs); "
            "retry with --no-coverage-guided."
        )
    survivors = [outcome for outcome in report.outcomes if outcome.status == MutantStatus.SURVIVED.value]
    for outcome in survivors:
        badge = apply_ansi_style("SURVIVED", "31", color_enabled)
        candidate = outcome.candidate
        safe_path = sanitize_terminal_text(candidate.file_path)
        safe_operator = sanitize_terminal_text(candidate.operator_name)
        safe_description = sanitize_terminal_text(candidate.description)
        safe_diff = sanitize_terminal_text(candidate.unified_diff_line)
        lines.append(
            f"  {badge} {safe_path}:{candidate.line_number} [{safe_operator}] "
            f"{safe_description} | {safe_diff}"
        )
    return "\n".join(lines)
