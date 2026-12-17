# ---
# title: cli-catalog-package
# description: ~/githubs/bin 단일 정본 명령줄 카탈로그 조회 패키지 공개 인터페이스
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-17'
# ---
# [왜] ~/githubs/bin 아래 횡단 자체 도구와 @oss 도구의 규칙·도움말·파이프 입출력을
#   단일 정본 카탈로그(bin-cli-catalog.json)에서 일관되게 조회·검증하기 위한 패키지를 구성한다.
# [동작] 입력: 패키지 임포트 → 처리: 모델·질의·렌더·CLI 진입점 상수와 버전 노출 → 출력: 공개 심볼 튜플.
# [확인] tests/test_cli_catalog.py, arch-fitness.py --strict, ruff check, source-header lint --strict 통과.
# [한계] 본 패키지는 읽기 전용 조회와 카탈로그 정합성 검증만 담당하며 대상 도구를 직접 실행하지 않는다.

"""Read-only catalog lookup package for ~/githubs/bin command-line tools."""

from __future__ import annotations

from cli_catalog.models import CLI_CATALOG_VERSION, DEFAULT_CATALOG_PATH, DEFAULT_SCHEMAS_DIR

__all__ = (
    "CLI_CATALOG_VERSION",
    "DEFAULT_CATALOG_PATH",
    "DEFAULT_SCHEMAS_DIR",
)
