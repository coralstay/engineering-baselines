# ---
# title: quality-gates-fitness-render
# description: FitnessReport JSON 직렬화(schema_version=1) 및 NO_COLOR 준수 텍스트 렌더러
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 아키텍처 피트니스 도메인 평가 엔진과 프레젠테이션 계층을 분리하고,
#   기존 텍스트 렌더러의 원시 ANSI/OSC 52/BiDi 누출(CWE-150)과 JSON 직렬화의 module_name 단독 서로게이트
#   크래시(RFC 8259 §8.1)를 cli_runtime 공유 살균 커널로 일원화 차단한다.
#   참고 도서: 엔터프라이즈 애플리케이션 아키텍처 패턴(Presentation 분리), 클린 소프트웨어(SRP), 굳코드 배드코드(일관된 출력 살균),
#   실용주의 프로그래머(DRY), 리팩터링 2판(Extract Module).
#   참고 표준: MITRE CWE-150 (https://cwe.mitre.org/data/definitions/150.html), RFC 8259 §8.1, RFC 3629 §10,
#   OWASP ASVS v5.0 V1.2, no-color.org.
# [동작] 입력: FitnessReport 및 color_enabled 불리언 →
#   처리: 서로게이트 살균 기반 schema_version=1 dict 조립 또는 NO_COLOR 준수 ANSI 텍스트 렌더링 →
#   출력: 결정론적 JSON dict 또는 터미널 안전 요약 텍스트
# [확인] tests/test_quality_gates_fitness.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 텍스트 출력은 위반 항목별 1줄 요약을 제공하며 상세 AST 트리는 JSON 출력이나 소스 라인을 참조한다.

from __future__ import annotations

from quality_gates.fitness_models import FitnessReport
from quality_gates.shared import (
    apply_ansi_style,
    sanitize_terminal_text,
    sanitize_utf8_surrogates,
)


def fitness_report_to_dict(report: FitnessReport) -> dict[str, object]:
    """Serialize FitnessReport into deterministic schema_version=1 JSON dict."""
    violation_items = [
        {
            "rule_id": item.rule_id,
            "severity": item.severity,
            "path": sanitize_utf8_surrogates(item.file_path),
            "file_path": sanitize_utf8_surrogates(item.file_path),
            "symbol_name": sanitize_utf8_surrogates(item.symbol_name),
            "line_number": item.line_number,
            "actual_value": item.actual_value,
            "threshold_value": item.threshold_value,
            "message": sanitize_utf8_surrogates(item.message),
            "fingerprint": sanitize_utf8_surrogates(item.fingerprint),
        }
        for item in report.violations
    ]
    return {
        "schema_version": report.schema_version,
        "tool": report.tool,
        "command": "arch-fitness",
        "version": report.version,
        "verdict": sanitize_utf8_surrogates(report.verdict),
        "summary": {
            "files": len(report.target_files),
            "violations": len(report.violations),
            "must_violations": sum(1 for item in report.violations if item.severity == "MUST"),
            "should_violations": sum(1 for item in report.violations if item.severity == "SHOULD"),
            "baselined_suppressed": report.baselined_count,
        },
        "items": violation_items,
        "violations": violation_items,
        "coupling": [
            {
                "module_name": sanitize_utf8_surrogates(item.module_name),
                "file_path": sanitize_utf8_surrogates(item.file_path),
                "efferent_internal": item.efferent_internal,
                "afferent_internal": item.afferent_internal,
                "total_imports": item.total_imports,
                "instability": item.instability,
            }
            for item in report.coupling_metrics
        ],
    }


def render_fitness_report_text(report: FitnessReport, color_enabled: bool) -> str:
    """Render FitnessReport into a CWE-150 sanitized, NO_COLOR-compliant text summary."""
    safe_verdict = sanitize_terminal_text(report.verdict)
    verdict_color = {"PASS": "32", "WARN": "33", "FAIL": "31"}.get(safe_verdict, "0")
    verdict_badge = apply_ansi_style(safe_verdict, verdict_color, color_enabled)
    summary_line = (
        f"Architecture Fitness: {verdict_badge} "
        f"(files={len(report.target_files)}, violations={len(report.violations)}, baselined={report.baselined_count})"
    )
    lines = [summary_line]
    for item in report.violations:
        safe_severity = sanitize_terminal_text(item.severity)
        sev_color = "31" if safe_severity == "MUST" else "33"
        sev_badge = apply_ansi_style(safe_severity, sev_color, color_enabled)
        safe_rule = sanitize_terminal_text(item.rule_id)
        safe_path = sanitize_terminal_text(item.file_path)
        safe_message = sanitize_terminal_text(item.message)
        lines.append(f"  [{sev_badge}] {safe_rule} {safe_path}:{item.line_number} — {safe_message}")
    return "\n".join(lines)
