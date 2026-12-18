#!/usr/bin/env python3
# ---
# title: cli-matrix
# description: 매 턴 명령어 실행 매트릭스·스냅샷(NDJSON) 기록·실험 루브릭 채점기 실행 진입점
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-18'
# updated_date: '2026-12-18'
# ---
# [왜] ~/githubs/bin/cli-matrix 상대 심볼릭 링크로 직접 실행될 때 저장소 루트를 sys.path에
#   결정론적으로 보강하고 cli_matrix.cli.main으로 위임하는 얇은 진입점을 둔다.
# [동작] 입력: 명령줄 인자(sys.argv[1:]) → 처리: cli_matrix.cli.main 실행 → 출력: 종료 코드 0/1/2/130/141.
# [확인] cli-audit ./cli-matrix.py --strict --help-contract --broken-pipe --pipe-probe "schema --json" 통과.
# [한계] 모든 도메인 로직은 cli_matrix/ 패키지에 있으며 본 파일은 실행 진입점 역할만 수행한다.

"""Executable entrypoint for cli-matrix."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from cli_matrix.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
