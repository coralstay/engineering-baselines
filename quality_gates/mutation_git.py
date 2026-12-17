# ---
# title: quality-gates-mutation-git
# description: CWE-88·diff.noprefix=true·헝크 본문 '++ b/' 주입에 안전한 Git 변경 라인 추출기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 collect_git_changed_lines는 `--no-textconv`·`core.fsmonitor=false` 누락으로 `.gitattributes`
#   textconv 외부 셸 명령을 실행했고(CWE-78), `str.splitlines()`가 `\f`/`\r`/`\u2028`에서 줄을 쪼개 헝크 파서 탈출과
#   무제한 `range(new_count)` OOM DoS(CWE-400)를 허용했다. 엄격 LF 분할, 헝크 상한, textconv/fsmonitor 차단으로 교정한다.
#   참고 도서: 굳코드 배드코드(방어적 파싱), 데이터 중심 어플리케이션 설계(경계 자원 제한),
#   Code Complete 2(Ch.8 방어적 프로그래밍), 리팩터링 2판(Extract Module).
#   참고 표준: OWASP ASVS v5.0 V1.2.5, MITRE CWE-78/CWE-88/CWE-150/CWE-400, RFC 8259 §12,
#   Git diff specification, POSIX.1-2024, ISO/IEC/IEEE 29119-4:2021.
# [동작] 입력: 저장소 루트, git_ref, 선택적 CancellationToken →
#   처리: `core.fsmonitor=false` + `--end-of-options`로 git_ref SHA 검증 후
#   `git -c core.fsmonitor=false -c core.quotepath=false -c diff.noprefix=false -c diff.mnemonicPrefix=false -c color.diff=false diff --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ -U0` 실행,
#   엄격 LF(`\n`) 분할 + 헝크 잔여 라인 카운팅 + 바운드 헝크 확장으로 안전 파싱 →
#   출력: 변경된 상대 경로별 수정 라인 번호 frozenset 매핑
# [확인] tests/test_quality_gates_mutation.py(diff.noprefix=true, '++ b/hijacked.py' 헝크 주입, CWE-88 옵션 주입 차단),
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] Git 워킹 트리가 아닌 디렉터리나 존재하지 않는 ref 입력 시 RuntimeError를 발생시킨다.

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from quality_gates.shared import CancellationToken, run_isolated_command

_MAX_HUNK_LINES = 100_000


@dataclass
class _DiffParserState:
    current_file: Path | None = None
    in_file_header: bool = False
    remaining_old: int = 0
    remaining_new: int = 0


def _resolve_verified_git_sha(
    repo_root: Path,
    git_ref: str,
    *,
    cancel_event: CancellationToken | None = None,
) -> str:
    if not git_ref or git_ref.startswith("-") or "\x00" in git_ref:
        raise ValueError(f"Invalid git ref (must be non-empty and not start with '-'): {git_ref!r}")
    verify_exec = run_isolated_command(
        ["git", "-c", "core.fsmonitor=false", "rev-parse", "--verify", "--end-of-options", git_ref],
        cwd=repo_root,
        timeout_seconds=15.0,
        cancel_event=cancel_event,
    )
    stdout_lines = verify_exec.stdout.strip().splitlines()
    verified_sha = stdout_lines[0].strip() if stdout_lines else ""
    if verify_exec.exit_code != 0 or not verified_sha:
        detail = verify_exec.stderr.strip() or verify_exec.error or f"exit {verify_exec.exit_code}"
        raise RuntimeError(f"Invalid or unknown git ref {git_ref!r}: {detail}")
    return verified_sha


def _parse_range_token(token: str) -> tuple[int, int] | None:
    range_spec = token[1:]
    try:
        if "," in range_spec:
            start_text, count_text = range_spec.split(",", 1)
            start_line, line_count = int(start_text), int(count_text)
        else:
            start_line, line_count = int(range_spec), 1
    except ValueError:
        return None
    if start_line < 0 or line_count < 0:
        return None
    return start_line, line_count


def _parse_hunk_header(hunk_header: str) -> tuple[int, int, int, int] | None:
    parts = hunk_header.split(" ")
    old_token = next((part for part in parts if part.startswith("-")), "")
    new_token = next((part for part in parts if part.startswith("+")), "")
    if not old_token or not new_token:
        return None
    old_range = _parse_range_token(old_token)
    new_range = _parse_range_token(new_token)
    if old_range is None or new_range is None:
        return None
    return old_range[0], old_range[1], new_range[0], new_range[1]


def _consume_hunk_body_line(line: str, state: _DiffParserState) -> None:
    if line.startswith("+"):
        state.remaining_new = max(0, state.remaining_new - 1)
    elif line.startswith("-"):
        state.remaining_old = max(0, state.remaining_old - 1)
    elif line.startswith(" "):
        state.remaining_old = max(0, state.remaining_old - 1)
        state.remaining_new = max(0, state.remaining_new - 1)


def _apply_hunk_header(
    line: str,
    state: _DiffParserState,
    changed: dict[Path, set[int]],
    *,
    remaining_lines: int,
) -> None:
    if state.current_file is None:
        return
    parsed = _parse_hunk_header(line)
    if parsed is None:
        return
    _, old_count, new_start, new_count = parsed
    line_bucket = changed.setdefault(state.current_file, set())
    bounded_count = min(max(0, new_count), max(0, remaining_lines), _MAX_HUNK_LINES)
    for offset in range(bounded_count):
        line_bucket.add(new_start + offset)
    state.remaining_old = max(0, old_count)
    state.remaining_new = max(0, new_count)


def _parse_unified_diff_lines(diff_stdout: str) -> dict[Path, frozenset[int]]:  # ---- 1
    """Parse git unified diff using strict LF splitting and bounded hunk tracking."""
    changed: dict[Path, set[int]] = {}
    state = _DiffParserState()
    lines = diff_stdout.split("\n")
    total_lines = len(lines)
    for line_index, line in enumerate(lines):
        if state.remaining_old > 0 or state.remaining_new > 0:
            _consume_hunk_body_line(line, state)
            continue
        if line.startswith("diff --git "):
            state.current_file = None
            state.in_file_header = True
        elif state.in_file_header and line == "+++ /dev/null":
            state.current_file = None
            state.in_file_header = False
        elif state.in_file_header and line.startswith("+++ b/"):
            state.current_file = Path(line[6:])
            state.in_file_header = False
        elif line.startswith("@@ "):
            _apply_hunk_header(
                line,
                state,
                changed,
                remaining_lines=total_lines - line_index - 1,
            )
    return {file_path: frozenset(lines_set) for file_path, lines_set in changed.items()}


def collect_git_changed_lines(
    repo_root: Path,
    git_ref: str,
    *,
    cancel_event: CancellationToken | None = None,
) -> dict[Path, frozenset[int]]:
    """Parse validated `git diff --no-ext-diff --no-textconv -U0 <verified_sha> --` safely."""
    verified_sha = _resolve_verified_git_sha(repo_root, git_ref, cancel_event=cancel_event)
    execution = run_isolated_command(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotepath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "color.diff=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "-U0",
            verified_sha,
            "--",
        ],
        cwd=repo_root,
        timeout_seconds=15.0,
        cancel_event=cancel_event,
    )
    if execution.exit_code != 0:
        detail = execution.stderr.strip() or execution.error or f"exit {execution.exit_code}"
        raise RuntimeError(f"git diff failed for ref {git_ref!r}: {detail}")
    return _parse_unified_diff_lines(execution.stdout)


# ======== 노트 ========
# 1 엄격 LF 분할 · 바운드 헝크 카운팅 diff 파싱 상태기계
#   설명: splitlines() 대신 엄격 LF('\n') 분할로 \f/\r/\u2028 헤더 탈출을 차단하고, 헝크 잔여 줄 카운팅 및 상한 제한으로 위조 헝크 OOM(CWE-400)과 textconv 명령 실행(CWE-78)을 방지한다.
#   관련: Git diff specification, OWASP ASVS v5.0 V1.2.5, CWE-78, CWE-88, CWE-150, CWE-400, RFC 8259 §12, 굳코드 배드코드
#   개념: 구문 문맥 파싱 · 헤더 스푸핑 및 OOM 방어
