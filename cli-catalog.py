#!/usr/bin/env python3
# ---
# title: cli-catalog
# description: ~/githubs/bin 명령줄 도구 단일 정본 카탈로그·파이프 조합·JSON 스키마 조회기 실행 진입점
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] ~/githubs/bin/cli-catalog 상대 심볼릭 링크로 직접 실행될 때 저장소 경로를 sys.path에
#   결정론적으로 보강하고 cli_catalog.cli.main으로 위임하는 얇은 진입점을 둔다.
# [동작] 입력: 명령줄 인자(sys.argv[1:]) → 처리: cli_catalog.cli.main 실행 → 출력: 종료 코드 0/1/2/130/141.
# [확인] cli-audit ./cli-catalog.py --strict --help-contract --pipe-probe "list --kind self --json" 통과.
# [한계] 모든 도메인 로직은 cli_catalog/ 패키지에 있으며 본 파일은 실행 진입점 역할만 수행한다.

"""Executable entrypoint for cli-catalog."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from cli_catalog.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
