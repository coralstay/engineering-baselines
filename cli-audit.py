#!/usr/bin/env python3
# ---
# title: cli-audit
# description: POSIX·GNU·NO_COLOR·sysexits·Agent-Ergonomic CLI 계약을 블랙박스로 검증하는 결정론적 감사 도구
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 워크스페이스에 자체 CLI 도구가 늘어나면서 --help·--version·NO_COLOR·오류 종료 코드 같은 기본 계약이
#   도구마다 어긋나는 회귀가 발생한다. 외부 의존성 없이 임의 실행 파일의 CLI 계약을 기계적으로 감사할 도구가 필요했다.
# [동작] 입력: 감사할 CLI 명령명 또는 실행 파일 경로 1개 이상(선택: `--timeout`, `--json`, `--strict`) →
#   처리: 실행 파일 해석(CLI-05), `--help`(CLI-01), `--version`(CLI-02), `NO_COLOR=1` ANSI 누출(CLI-03),
#   미지원 플래그 비-0 종료·Traceback 미노출(CLI-04)을 비대화형(stdin=DEVNULL) 서브프로세스로 검사 →
#   출력: 사람용 요약표 또는 `--json` 리포트, 통과 exit 0 · 규칙 위반(또는 --strict 경고) exit 1 · 인자 오류 exit 2
# [확인] tests/test_cli_audit.py 단위·통합 테스트(시스템 python3 3.9), `cli-audit.py` 자기 감사 및
#   워크스페이스 실전 CLI 대상 실행, `ruff check`, `source-header lint --strict` 통과.
# [한계] 부작용 없는 안전한 읽기 전용 플래그(--help, --version, 미지원 플래그)만 호출하므로 쓰기 서브커맨드의
#   --dry-run·멱등성이나 도메인 출력 의미 정확성은 각 도구의 자체 테스트로 별도 검증해야 한다.

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"
SCHEMA_VERSION = 1
DEFAULT_TIMEOUT = 5.0
INVALID_FLAG = "--__cli_audit_invalid_flag__"
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
TRACEBACK_MARKER = "Traceback (most recent call last):"


@dataclass(frozen=True)
class CheckResult:
    rule_id: str
    level: str
    status: str
    detail: str
    returncode: int | None = None


@dataclass(frozen=True)
class TargetReport:
    target: str
    resolved_path: str | None
    verdict: str
    checks: list[CheckResult]


def resolve_executable(target: str) -> tuple[str | None, str | None]:
    """Resolve a command name or explicit path to an executable file path."""
    if os.sep in target or (os.altsep and os.altsep in target):
        candidate = Path(target).expanduser()
        if not candidate.exists():
            return None, f"Path does not exist: {target}"
        if not candidate.is_file():
            return None, f"Path is not a regular file: {target}"
        if not os.access(candidate, os.X_OK):
            return None, f"File is not executable (missing +x): {target}"
        return str(candidate.resolve()), None

    found = shutil.which(target)
    if found is None:
        return None, f"Command not found on PATH: {target}"
    if not os.access(found, os.X_OK):
        return None, f"Resolved path is not executable: {found}"
    return str(Path(found).resolve()), None


def build_clean_env(no_color: bool) -> dict[str, str]:
    """Construct a deterministic environment for subprocess auditing."""
    env = dict(os.environ)
    env.pop("FORCE_COLOR", None)
    env.pop("CLICOLOR_FORCE", None)
    if no_color:
        env["NO_COLOR"] = "1"
        env["TERM"] = "xterm-256color"
    else:
        env.pop("NO_COLOR", None)
    return env


def run_probe(
    executable: str,
    args: Sequence[str],
    timeout: float,
    no_color: bool,
) -> tuple[int | None, str, str, str | None]:
    """Execute a target CLI non-interactively with timeout protection."""
    try:
        completed = subprocess.run(
            [executable, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=build_clean_env(no_color=no_color),
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "", "", f"Timed out after {timeout:.1f}s (possible interactive hang)"
    except OSError as exc:
        return None, "", "", f"Failed to execute command: {exc}"

    return completed.returncode, completed.stdout, completed.stderr, None


def check_help(executable: str, timeout: float) -> CheckResult:
    rc, stdout, stderr, error = run_probe(executable, ["--help"], timeout, no_color=False)
    if error is not None:
        return CheckResult("CLI-01", "MUST", "FAIL", error, rc)
    if TRACEBACK_MARKER in stderr or TRACEBACK_MARKER in stdout:
        return CheckResult("CLI-01", "MUST", "FAIL", "Unhandled Python traceback during --help", rc)
    if rc != 0:
        return CheckResult("CLI-01", "MUST", "FAIL", f"--help exited with {rc} (expected 0)", rc)
    if not stdout.strip():
        return CheckResult("CLI-01", "MUST", "FAIL", "--help produced empty stdout", rc)
    first_line = stdout.strip().splitlines()[0][:80]
    return CheckResult("CLI-01", "MUST", "PASS", f"--help exit 0 ({first_line})", rc)


def check_version(executable: str, timeout: float) -> CheckResult:
    rc, stdout, stderr, error = run_probe(executable, ["--version"], timeout, no_color=False)
    if error is not None:
        return CheckResult("CLI-02", "SHOULD", "WARN", error, rc)
    if rc == 0 and stdout.strip():
        first_line = stdout.strip().splitlines()[0][:80]
        return CheckResult("CLI-02", "SHOULD", "PASS", f"--version exit 0 ({first_line})", rc)
    if rc == 0 and stderr.strip():
        first_line = stderr.strip().splitlines()[0][:80]
        return CheckResult("CLI-02", "SHOULD", "PASS", f"--version exit 0 via stderr ({first_line})", rc)
    return CheckResult("CLI-02", "SHOULD", "WARN", f"--version not supported or exited with {rc}", rc)


def check_no_color(executable: str, timeout: float) -> CheckResult:
    rc, stdout, stderr, error = run_probe(executable, ["--help"], timeout, no_color=True)
    if error is not None:
        return CheckResult("CLI-03", "MUST", "FAIL", error, rc)
    matches = ANSI_ESCAPE_RE.findall(stdout) + ANSI_ESCAPE_RE.findall(stderr)
    if matches:
        return CheckResult(
            "CLI-03",
            "MUST",
            "FAIL",
            f"Detected {len(matches)} ANSI escape sequence(s) while NO_COLOR=1",
            rc,
        )
    return CheckResult("CLI-03", "MUST", "PASS", "Zero ANSI escape sequences under NO_COLOR=1", rc)


def check_invalid_flag(executable: str, timeout: float) -> CheckResult:
    rc, stdout, stderr, error = run_probe(executable, [INVALID_FLAG], timeout, no_color=True)
    if error is not None:
        return CheckResult("CLI-04", "MUST", "FAIL", error, rc)
    combined = f"{stdout}\n{stderr}"
    if TRACEBACK_MARKER in combined:
        return CheckResult("CLI-04", "MUST", "FAIL", "Unhandled Python traceback on unknown flag", rc)
    if rc == 0:
        return CheckResult("CLI-04", "MUST", "FAIL", "Unknown flag exited with 0 (expected non-zero)", rc)
    note = "standard usage code" if rc in (2, 64) else "non-zero exit"
    return CheckResult("CLI-04", "MUST", "PASS", f"Unknown flag rejected with exit {rc} ({note})", rc)


def compute_verdict(checks: Sequence[CheckResult], strict: bool) -> str:
    if any(c.status == "FAIL" for c in checks):
        return "FAIL"
    if any(c.status == "WARN" for c in checks):
        return "FAIL" if strict else "WARN"
    return "PASS"


def audit_target(target: str, timeout: float, strict: bool) -> TargetReport:
    resolved, err = resolve_executable(target)
    if resolved is None:
        checks = [
            CheckResult("CLI-01", "MUST", "SKIP", "Skipped: target not executable"),
            CheckResult("CLI-02", "SHOULD", "SKIP", "Skipped: target not executable"),
            CheckResult("CLI-03", "MUST", "SKIP", "Skipped: target not executable"),
            CheckResult("CLI-04", "MUST", "SKIP", "Skipped: target not executable"),
            CheckResult("CLI-05", "MUST", "FAIL", err or f"Unresolvable target: {target}"),
        ]
        return TargetReport(target=target, resolved_path=None, verdict="FAIL", checks=checks)

    checks = [
        check_help(resolved, timeout),
        check_version(resolved, timeout),
        check_no_color(resolved, timeout),
        check_invalid_flag(resolved, timeout),
        CheckResult("CLI-05", "MUST", "PASS", f"Resolved executable: {resolved}"),
    ]
    verdict = compute_verdict(checks, strict=strict)
    return TargetReport(target=target, resolved_path=resolved, verdict=verdict, checks=checks)


def use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def colorize(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def build_payload(reports: Sequence[TargetReport], strict: bool) -> dict[str, object]:
    counts = {"targets": len(reports), "pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for report in reports:
        for check in report.checks:
            key = check.status.lower()
            if key in counts:
                counts[key] += 1

    if any(r.verdict == "FAIL" for r in reports):
        overall = "FAIL"
    elif any(r.verdict == "WARN" for r in reports):
        overall = "WARN"
    else:
        overall = "PASS"

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "cli-audit",
        "version": __version__,
        "strict": strict,
        "verdict": overall,
        "summary": counts,
        "results": [
            {
                "target": r.target,
                "resolved_path": r.resolved_path,
                "verdict": r.verdict,
                "checks": [asdict(c) for c in r.checks],
            }
            for r in reports
        ],
    }


def render_text(payload: dict[str, object]) -> str:
    color = use_color()
    status_colors = {"PASS": "32", "WARN": "33", "FAIL": "31", "SKIP": "90"}
    lines: list[str] = []

    results = payload["results"]
    assert isinstance(results, list)
    for item in results:
        verdict = str(item["verdict"])
        badge = colorize(f"[{verdict}]", status_colors.get(verdict, "0"), color)
        resolved = item["resolved_path"] or "unresolved"
        lines.append(f"{badge} {item['target']} ({resolved})")
        for chk in item["checks"]:
            st = str(chk["status"])
            st_badge = colorize(f"{st:4s}", status_colors.get(st, "0"), color)
            lines.append(f"  {st_badge} {chk['rule_id']} ({chk['level']:6s})  {chk['detail']}")

    summary = payload["summary"]
    assert isinstance(summary, dict)
    overall = str(payload["verdict"])
    overall_badge = colorize(overall, status_colors.get(overall, "0"), color)
    lines.append(
        f"\nSummary: {overall_badge} "
        f"(targets={summary['targets']}, pass={summary['pass']}, "
        f"warn={summary['warn']}, fail={summary['fail']}, skip={summary['skip']})"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli-audit",
        description=(
            "Audit CLI executables against POSIX/GNU/NO_COLOR/sysexits/Agent-Ergonomic "
            "black-box contracts (CLI-01 ~ CLI-05)."
        ),
        epilog=(
            "Examples:\n"
            "  cli-audit req-lint\n"
            "  cli-audit cli-audit req-lint doctree --strict\n"
            "  cli-audit ./cli-audit.py --json"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets",
        nargs="+",
        help="One or more CLI command names on PATH or explicit executable paths.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-probe subprocess timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit deterministic machine-readable JSON to stdout.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat SHOULD warnings (e.g. missing --version) as audit failures.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be a positive number")

    reports = [audit_target(target, timeout=args.timeout, strict=args.strict) for target in args.targets]
    payload = build_payload(reports, strict=args.strict)

    if args.as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(render_text(payload))

    return 1 if payload["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
