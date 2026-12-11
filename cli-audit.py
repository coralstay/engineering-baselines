#!/usr/bin/env python3
# ---
# title: cli-audit
# description: POSIX·GNU·NO_COLOR·sysexits·Agent-Ergonomic CLI 계약을 블랙박스로 검증하는 결정론적 감사 도구
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-11'
# ---
# [왜] 워크스페이스에 자체 CLI 도구가 늘어나면서 --help·--version·NO_COLOR·오류 종료 코드 같은 기본 계약이
#   도구마다 어긋나는 회귀가 발생한다. 외부 의존성 없이 임의 실행 파일의 CLI 계약을 기계적으로 감사할 도구가 필요했다.
# [동작] 입력: 감사할 CLI 명령명 또는 실행 파일 경로 1개 이상(선택: `--timeout`, `--json`, `--strict`) →
#   처리: 실행 파일 해석(CLI-05), `--help`(CLI-01), `--version`(CLI-02), `NO_COLOR=1` ANSI 누출(CLI-03),
#   미지원 플래그 비-0 종료·시그널 크래시·Traceback 미노출(CLI-04)을 비대화형(stdin=DEVNULL, 독립 프로세스 그룹)으로 검사 →
#   출력: 제어문자·ANSI가 정제된 사람용 요약표 또는 `--json` 리포트, 통과 exit 0 · 규칙 위반(또는 --strict 경고) exit 1 · 인자 오류 exit 2
# [확인] tests/test_cli_audit.py 및 tests/test_cli_audit_properties.py 단위·회귀·프로퍼티 테스트(unittest + pytest/Hypothesis),
#   `cli-audit.py` 자기 감사 및 워크스페이스 실전 CLI 2회 연속 멱등 감사, `ruff check`, `source-header lint --strict` 통과.
# [한계] 부작용 없는 안전한 읽기 전용 플래그(--help, --version, 미지원 플래그)만 호출하므로 쓰기 서브커맨드의
#   --dry-run·멱등성이나 도메인 출력 의미 정확성은 각 도구의 자체 테스트로 별도 검증해야 한다.

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "0.1.0"
SCHEMA_VERSION = 1
DEFAULT_TIMEOUT = 5.0
INVALID_FLAG = "--__cli_audit_invalid_flag__"
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9:;<=>?]*[ -/]*[@-~]")
OSC_ESCAPE_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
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


def extract_preview_line(text: str, max_len: int = 80) -> str:
    """Extract the first visible line, stripping ANSI/OSC escapes and control characters."""
    if max_len <= 0 or not text:
        return ""
    cleaned = OSC_ESCAPE_RE.sub("", text)
    cleaned = ANSI_ESCAPE_RE.sub("", cleaned)
    for raw_line in cleaned.splitlines():
        normalized = CONTROL_CHARS_RE.sub(" ", raw_line).strip()
        if normalized:
            return normalized[:max_len].rstrip()
    return ""


def _format_timeout(timeout: float) -> str:
    return f"{timeout:.1f}s" if timeout >= 0.1 else f"{timeout:g}s"


def resolve_executable(target: str) -> tuple[str | None, str | None]:
    """Resolve a command name or explicit path to an executable file path."""
    if not target:
        return None, "Target command or path must not be empty"
    if "\x00" in target:
        return None, "Target path contains invalid NUL byte"

    try:
        if os.sep in target or (os.altsep and os.altsep in target):
            candidate = Path(target).expanduser()
            if not candidate.exists():
                if candidate.is_symlink():
                    return None, f"Broken symlink: {target}"
                return None, f"Path does not exist: {target}"
            if not candidate.is_file():
                return None, f"Path is not a regular file: {target}"
            if not os.access(candidate, os.X_OK):
                return None, f"File is not executable (missing +x): {target}"
            return str(candidate.resolve()), None

        found = shutil.which(target)
        if found is None:
            return None, f"Command not found on PATH: {target}"
        resolved = Path(found).resolve()
        if not resolved.is_file():
            return None, f"Resolved path is not a regular file: {resolved}"
        if not os.access(resolved, os.X_OK):
            return None, f"Resolved path is not executable: {resolved}"
        return str(resolved), None
    except (OSError, ValueError, RuntimeError) as exc:
        return None, f"Failed to resolve target {target!r}: {exc}"


def build_clean_env(no_color: bool) -> dict[str, str]:
    """Construct a deterministic environment for subprocess auditing."""
    env = dict(os.environ)
    for var in ("FORCE_COLOR", "CLICOLOR_FORCE", "PYTHON_COLORS", "PY_COLORS"):
        env.pop(var, None)
    if no_color:
        env["NO_COLOR"] = "1"
        env["TERM"] = "xterm-256color"
    else:
        env.pop("NO_COLOR", None)
    return env


def _terminate_process_tree(proc: subprocess.Popen[str], use_pgroup: bool) -> None:
    """Terminate the probe process and (on POSIX) its entire process group."""
    if use_pgroup:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except OSError:
            pass
    try:
        if proc.poll() is None:
            proc.kill()
    except OSError:
        pass


def run_probe(
    executable: str,
    args: Sequence[str],
    timeout: float,
    no_color: bool,
) -> tuple[int | None, str, str, str | None]:
    """Execute a target CLI non-interactively with timeout and process-group cleanup."""
    if not math.isfinite(timeout) or timeout <= 0:
        return None, "", "", f"Invalid timeout value: {timeout}"

    cmd = [executable, *args]
    if any("\x00" in part for part in cmd):
        return None, "", "", "Failed to execute command: argument contains NUL byte"

    use_pgroup = os.name == "posix"
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=build_clean_env(no_color=no_color),
            start_new_session=use_pgroup,
        )
    except (OSError, ValueError) as exc:
        return None, "", "", f"Failed to execute command: {exc}"

    with proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _terminate_process_tree(proc, use_pgroup)
            try:
                proc.communicate(timeout=1.0)
            except subprocess.TimeoutExpired:
                _terminate_process_tree(proc, use_pgroup)
                proc.wait()
            return (
                None,
                "",
                "",
                f"Timed out after {_format_timeout(timeout)} (possible interactive hang)",
            )
        except OSError as exc:
            _terminate_process_tree(proc, use_pgroup)
            proc.wait()
            return None, "", "", f"Failed to execute command: {exc}"

    return proc.returncode, stdout, stderr, None


def evaluate_help(
    rc: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
    if error is not None:
        return CheckResult("CLI-01", "MUST", "FAIL", error, rc)
    if TRACEBACK_MARKER in stderr or TRACEBACK_MARKER in stdout:
        return CheckResult("CLI-01", "MUST", "FAIL", "Unhandled Python traceback during --help", rc)
    if rc != 0:
        return CheckResult("CLI-01", "MUST", "FAIL", f"--help exited with {rc} (expected 0)", rc)
    first_line = extract_preview_line(stdout)
    if not first_line:
        return CheckResult("CLI-01", "MUST", "FAIL", "--help produced empty stdout", rc)
    return CheckResult("CLI-01", "MUST", "PASS", f"--help exit 0 ({first_line})", rc)


def evaluate_version(
    rc: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
    if error is not None:
        return CheckResult("CLI-02", "SHOULD", "WARN", error, rc)
    if TRACEBACK_MARKER in stderr or TRACEBACK_MARKER in stdout:
        return CheckResult("CLI-02", "SHOULD", "WARN", "Unhandled Python traceback during --version", rc)
    if rc == 0:
        out_line = extract_preview_line(stdout)
        if out_line:
            return CheckResult("CLI-02", "SHOULD", "PASS", f"--version exit 0 ({out_line})", rc)
        err_line = extract_preview_line(stderr)
        if err_line:
            return CheckResult("CLI-02", "SHOULD", "PASS", f"--version exit 0 via stderr ({err_line})", rc)
        return CheckResult("CLI-02", "SHOULD", "WARN", "--version exited with 0 but produced empty output", rc)
    return CheckResult("CLI-02", "SHOULD", "WARN", f"--version not supported or exited with {rc}", rc)


def evaluate_no_color(
    rc: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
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


def evaluate_invalid_flag(
    rc: int | None,
    stdout: str,
    stderr: str,
    error: str | None,
) -> CheckResult:
    if error is not None:
        return CheckResult("CLI-04", "MUST", "FAIL", error, rc)
    combined = f"{stdout}\n{stderr}"
    if TRACEBACK_MARKER in combined:
        return CheckResult("CLI-04", "MUST", "FAIL", "Unhandled Python traceback on unknown flag", rc)
    if rc is None:
        return CheckResult("CLI-04", "MUST", "FAIL", "Unknown flag produced no exit code", rc)
    if rc < 0:
        return CheckResult("CLI-04", "MUST", "FAIL", f"Process terminated by signal {-rc} on unknown flag", rc)
    if rc == 0:
        return CheckResult("CLI-04", "MUST", "FAIL", "Unknown flag exited with 0 (expected non-zero)", rc)
    note = "standard usage code" if rc in (2, 64) else "non-zero exit"
    return CheckResult("CLI-04", "MUST", "PASS", f"Unknown flag rejected with exit {rc} ({note})", rc)


def check_help(executable: str, timeout: float) -> CheckResult:
    return evaluate_help(*run_probe(executable, ["--help"], timeout, no_color=False))


def check_version(executable: str, timeout: float) -> CheckResult:
    return evaluate_version(*run_probe(executable, ["--version"], timeout, no_color=False))


def check_no_color(executable: str, timeout: float) -> CheckResult:
    return evaluate_no_color(*run_probe(executable, ["--help"], timeout, no_color=True))


def check_invalid_flag(executable: str, timeout: float) -> CheckResult:
    return evaluate_invalid_flag(*run_probe(executable, [INVALID_FLAG], timeout, no_color=True))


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
        overall = "FAIL" if strict else "WARN"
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


def render_text(payload: dict[str, object], color: bool | None = None) -> str:
    use_ansi = use_color() if color is None else color
    status_colors = {"PASS": "32", "WARN": "33", "FAIL": "31", "SKIP": "90"}
    lines: list[str] = []

    results = payload["results"]
    assert isinstance(results, list)
    for item in results:
        verdict = str(item["verdict"])
        badge = colorize(f"[{verdict}]", status_colors.get(verdict, "0"), use_ansi)
        resolved = item["resolved_path"] or "unresolved"
        lines.append(f"{badge} {item['target']} ({resolved})")
        for chk in item["checks"]:
            st = str(chk["status"])
            st_badge = colorize(f"{st:4s}", status_colors.get(st, "0"), use_ansi)
            lines.append(f"  {st_badge} {chk['rule_id']} ({chk['level']:6s})  {chk['detail']}")

    summary = payload["summary"]
    assert isinstance(summary, dict)
    overall = str(payload["verdict"])
    overall_badge = colorize(overall, status_colors.get(overall, "0"), use_ansi)
    lines.append(
        f"\nSummary: {overall_badge} "
        f"(targets={summary['targets']}, pass={summary['pass']}, "
        f"warn={summary['warn']}, fail={summary['fail']}, skip={summary['skip']})"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser_kwargs: dict[str, object] = {
        "prog": "cli-audit",
        "description": (
            "Audit CLI executables against POSIX/GNU/NO_COLOR/sysexits/Agent-Ergonomic "
            "black-box contracts (CLI-01 ~ CLI-05)."
        ),
        "epilog": (
            "Examples:\n"
            "  cli-audit req-lint\n"
            "  cli-audit cli-audit req-lint doctree --strict\n"
            "  cli-audit ./cli-audit.py --json"
        ),
        "formatter_class": argparse.RawDescriptionHelpFormatter,
    }
    if sys.version_info >= (3, 14):
        parser_kwargs["color"] = use_color()
    parser = argparse.ArgumentParser(**parser_kwargs)  # type: ignore[arg-type]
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

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")

    reports = [audit_target(target, timeout=args.timeout, strict=args.strict) for target in args.targets]
    payload = build_payload(reports, strict=args.strict)

    if args.as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(render_text(payload))

    return 1 if payload["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
