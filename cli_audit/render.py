# ---
# title: cli-audit-render
# description: 터미널 색상 정책(TerminalColorPolicy) 및 전 필드 살균 텍스트/RFC 8259 JSON 리포트 렌더러
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 TextReportRenderer는 status·verdict·summary 카운트를 살균하지 않아 NO_COLOR=1에서도 ANSI 이스케이프가
#   누출되었고, Sequence 타입 가드가 str/bytes를 허용했으며, render()와 _render_mapping_payload()가 중복되고
#   Verdict와 CheckStatus ANSI 맵이 혼용(Connascence of Meaning)되었다. 공통 커널과 단일 포맷 헬퍼로 통합한다.
#   참고 도서: 리팩터링 2판(Extract Function · Replace Primitive with Object), 클린 소프트웨어(OCP · SRP · CQS),
#   소프트웨어 아키텍처 The Hard Parts(Connascence of Meaning), Code Complete 2(Ch.8.2 방어적 프로그래밍).
#   참고 표준: no-color.org (https://no-color.org/), force-color.org (https://force-color.org/),
#   clig.dev (https://clig.dev/), RFC 8259 §7-8.1, CWE-150 (https://cwe.mitre.org/data/definitions/150.html).
# [동작] 입력: AuditReport(또는 하위 호환 dict 페이로드), ColorPreference, 환경변수/스트림 →
#   처리: cli_runtime 색상 정책 위임, Verdict/CheckStatus 스타일 맵 분리, str/bytes 제외 Sequence 타입 가드,
#   status·verdict·summary 포함 전 필드 살균 및 단일 포맷터로 텍스트/JSON 렌더링 →
#   출력: NO_COLOR 0-이스케이프 불변식이 보장된 사람용 텍스트 또는 RFC 8259 호환 JSON 문자열
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_properties.py, tests/test_cli_audit_core.py,
#   tests/test_quality_gates_mutation.py(Mutation >= 85%), `arch-fitness.py --strict` 통과.
# [한계] JSON 스키마 v1 하위 호환을 위해 체크의 종료 코드 직렬화 키는 `"returncode"`를 유지한다.

"""Terminal color policy and sanitized text/JSON report renderers for cli_audit."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

from cli_audit.models import (
    AuditReport,
    CheckResult,
    CheckStatus,
    ColorPreference,
    TargetReport,
    Verdict,
)
from cli_audit.sanitize import sanitize_surrogates, sanitize_terminal_text
from cli_runtime import (
    TtyStream,
    apply_ansi_style,
    escape_c1_controls_for_json,
    should_colorize_stream,
)

_CHECK_STATUS_ANSI_CODES: dict[str, str] = {
    CheckStatus.PASS.value: "32",
    CheckStatus.WARN.value: "33",
    CheckStatus.FAIL.value: "31",
    CheckStatus.SKIP.value: "90",
}
_VERDICT_ANSI_CODES: dict[str, str] = {
    Verdict.PASS.value: "32",
    Verdict.WARN.value: "33",
    Verdict.FAIL.value: "31",
}


def _is_non_string_sequence(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


class TerminalColorPolicy:  # ---- 1
    """Determine whether ANSI color output is permitted per no-color/force-color/clig.dev."""

    @staticmethod
    def should_colorize(
        preference: ColorPreference = ColorPreference.AUTO,
        env: Mapping[str, str] | None = None,
        stream: TtyStream | None = None,
    ) -> bool:
        """Return True when ANSI styling is enabled for the given preference, env, and stream."""
        return should_colorize_stream(preference.value, env=env, stream=stream)


def should_use_color(
    env: Mapping[str, str] | None = None,
    stream: TtyStream | None = None,
) -> bool:
    """Query whether automatic color output should be enabled for the target stream."""
    return TerminalColorPolicy.should_colorize(ColorPreference.AUTO, env=env, stream=stream)


def colorize(text: str, ansi_sgr_code: str, enabled: bool) -> str:
    """Wrap text with an ANSI SGR sequence only when color output is enabled."""
    return apply_ansi_style(text, ansi_sgr_code, enabled)


def _serialize_check(check: CheckResult) -> dict[str, object]:
    serialized: dict[str, object] = {
        "rule_id": sanitize_surrogates(check.rule_id),
        "level": sanitize_surrogates(check.level),
        "status": sanitize_surrogates(check.status),
        "detail": sanitize_surrogates(check.detail),
        "returncode": check.exit_code,
    }
    if check.remediation_hint is not None:
        serialized["remediation_hint"] = sanitize_surrogates(check.remediation_hint)
    return serialized


def _serialize_target(report: TargetReport) -> dict[str, object]:
    resolved_safe = (
        None if report.resolved_path is None else sanitize_surrogates(report.resolved_path)
    )
    return {
        "target": sanitize_surrogates(report.target),
        "resolved_path": resolved_safe,
        "verdict": sanitize_surrogates(report.verdict),
        "checks": [_serialize_check(check) for check in report.checks],
    }


class JsonReportRenderer:
    """Render AuditReport into deterministic, RFC 8259 §8.1 UTF-8 safe JSON."""

    def to_payload(self, report: AuditReport) -> dict[str, object]:
        """Convert an AuditReport into a surrogate-safe JSON-serializable dictionary."""
        serialized_results = [_serialize_target(target_report) for target_report in report.results]
        return {
            "schema_version": report.schema_version,
            "tool": report.tool,
            "command": "audit",
            "version": report.version,
            "strict": report.strict,
            "verdict": sanitize_surrogates(report.verdict),
            "summary": report.summary.to_dict(),
            "results": serialized_results,
            "items": serialized_results,
        }

    def render(self, report: AuditReport) -> str:
        """Render an AuditReport as formatted RFC 8259 JSON with C1 controls escaped."""
        raw_json = json.dumps(self.to_payload(report), ensure_ascii=False, indent=2)
        return escape_c1_controls_for_json(raw_json)


def _format_check_lines(
    rule_id: str,
    level: str,
    status: str,
    detail: str,
    remediation_hint: str | None,
    color_enabled: bool,
) -> list[str]:
    safe_status = sanitize_terminal_text(status)
    status_code = _CHECK_STATUS_ANSI_CODES.get(safe_status, "0")
    status_badge = colorize(f"{safe_status:4s}", status_code, color_enabled)
    safe_rule_id = sanitize_terminal_text(rule_id)
    safe_level = sanitize_terminal_text(level)
    safe_detail = sanitize_terminal_text(detail)
    rendered_lines = [f"  {status_badge} {safe_rule_id} ({safe_level:6s})  {safe_detail}"]
    if remediation_hint and safe_status in (CheckStatus.FAIL.value, CheckStatus.WARN.value):
        rendered_lines.append(f"    Fix: {sanitize_terminal_text(remediation_hint)}")
    return rendered_lines


def _format_target_header(
    verdict: str,
    target: str,
    resolved_path: str | None,
    color_enabled: bool,
) -> str:
    safe_verdict = sanitize_terminal_text(verdict)
    verdict_code = _VERDICT_ANSI_CODES.get(safe_verdict, "0")
    verdict_badge = colorize(f"[{safe_verdict}]", verdict_code, color_enabled)
    safe_target = sanitize_terminal_text(target)
    resolved_display = sanitize_terminal_text(resolved_path) if resolved_path else "unresolved"
    return f"{verdict_badge} {safe_target} ({resolved_display})"


def _format_summary_line(
    overall_verdict: str,
    summary_values: Mapping[str, object],
    color_enabled: bool,
) -> str:
    safe_verdict = sanitize_terminal_text(overall_verdict)
    verdict_code = _VERDICT_ANSI_CODES.get(safe_verdict, "0")
    overall_badge = colorize(safe_verdict, verdict_code, color_enabled)
    targets_text = sanitize_terminal_text(str(summary_values.get("targets", 0)))
    pass_text = sanitize_terminal_text(str(summary_values.get("pass", 0)))
    warn_text = sanitize_terminal_text(str(summary_values.get("warn", 0)))
    fail_text = sanitize_terminal_text(str(summary_values.get("fail", 0)))
    skip_text = sanitize_terminal_text(str(summary_values.get("skip", 0)))
    return (
        f"\nSummary: {overall_badge} "
        f"(targets={targets_text}, pass={pass_text}, warn={warn_text}, "
        f"fail={fail_text}, skip={skip_text})"
    )


def _format_target_mapping(
    target_entry: Mapping[str, object],
    color_enabled: bool,
) -> list[str]:
    raw_resolved = target_entry.get("resolved_path")
    resolved_path_text = str(raw_resolved) if raw_resolved else None
    lines = [
        _format_target_header(
            str(target_entry.get("verdict", Verdict.FAIL.value)),
            str(target_entry.get("target", "")),
            resolved_path_text,
            color_enabled,
        )
    ]
    checks_raw = target_entry.get("checks", ())
    if _is_non_string_sequence(checks_raw):
        for check_entry in checks_raw:
            if isinstance(check_entry, Mapping):
                hint_raw = check_entry.get("remediation_hint")
                lines.extend(
                    _format_check_lines(
                        str(check_entry.get("rule_id", "")),
                        str(check_entry.get("level", "")),
                        str(check_entry.get("status", "")),
                        str(check_entry.get("detail", "")),
                        str(hint_raw) if hint_raw is not None else None,
                        color_enabled,
                    )
                )
    return lines


class TextReportRenderer:  # ---- 2
    """Render AuditReport into CWE-150 terminal-injection-safe human-readable text."""

    def render(self, report: AuditReport, color_enabled: bool) -> str:
        """Render a typed AuditReport into sanitized human-readable lines."""
        lines: list[str] = []
        for target_report in report.results:
            lines.append(
                _format_target_header(
                    target_report.verdict,
                    target_report.target,
                    target_report.resolved_path,
                    color_enabled,
                )
            )
            for check in target_report.checks:
                lines.extend(
                    _format_check_lines(
                        check.rule_id,
                        check.level,
                        check.status,
                        check.detail,
                        check.remediation_hint,
                        color_enabled,
                    )
                )
        summary_line = _format_summary_line(
            report.verdict,
            report.summary.to_dict(),
            color_enabled,
        )
        lines.append(summary_line)
        return "\n".join(lines)

    def render_payload(
        self,
        payload: AuditReport | Mapping[str, object],
        color_enabled: bool,
    ) -> str:
        """Render either a typed AuditReport or a legacy mapping payload without assert guards."""
        if isinstance(payload, AuditReport):
            return self.render(payload, color_enabled=color_enabled)
        return self._render_mapping_payload(payload, color_enabled=color_enabled)

    def _render_mapping_payload(
        self,
        payload: Mapping[str, object],
        color_enabled: bool,
    ) -> str:
        results_raw = payload.get("results")
        summary_raw = payload.get("summary")
        if not _is_non_string_sequence(results_raw) or not isinstance(summary_raw, Mapping):
            raise TypeError(
                "Audit payload must contain non-string sequence 'results' and mapping 'summary'",
            )
        lines: list[str] = []
        for target_entry in results_raw:
            if not isinstance(target_entry, Mapping):
                raise TypeError("Each entry in payload['results'] must be a mapping")
            lines.extend(_format_target_mapping(target_entry, color_enabled))
        overall_verdict = str(payload.get("verdict", Verdict.FAIL.value))
        lines.append(_format_summary_line(overall_verdict, summary_raw, color_enabled))
        return "\n".join(lines)


# ======== 노트 ========
# 1 터미널 색상 우선순위 정책
#   설명: --color > NO_COLOR(비공백, "" 무시) > FORCE_COLOR(0 제외 비공백) > PYTHON_COLORS > TERM=dumb > isatty() 순으로 판정한다.
#   관련: no-color.org (https://no-color.org/), force-color.org (https://force-color.org/), clig.dev, cli_runtime.py
#   개념: 환경 우선순위 · 무색 불변식
# 2 전 필드 CWE-150 터미널 살균 렌더링
#   설명: target·resolved_path·detail뿐 아니라 status·verdict·summary 카운트까지 전 필드를 살균해 NO_COLOR 0-이스케이프를 강제한다.
#   관련: CWE-150 (https://cwe.mitre.org/data/definitions/150.html), Code Complete 2 Ch.8.2, cli_audit/sanitize.py
#   개념: 출력 이스케이프 방어 · 방어적 렌더링
