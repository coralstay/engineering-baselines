# ---
# title: cli-matrix-init
# description: 매 턴 명령어 실행 매트릭스·스냅샷 기록기(cli_matrix) 패키지 초기화 모듈
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-18'
# updated_date: '2026-12-18'
# ---
# [왜] AI로 개발하기 실험 2에서 매 턴 호출된 명령줄 도구와 파이프 조합을 단일 정본 카탈로그 기준으로
#   스냅샷(NDJSON) 저장하고 Turn x Tool 실행 매트릭스·루브릭 채점표를 생성하는 패키지 경계를 정의한다.
# [동작] 입력: 패키지 임포트 → 처리: 버전·기본 경로 상수 노출 → 출력: CLI_MATRIX_VERSION 등 공개 심볼.
# [확인] tests/test_cli_matrix.py, arch-fitness.py --strict, ruff check, source-header lint --strict 통과.
# [한계] 패키지 메타데이터만 제공하며 파싱·수집·스냅샷·렌더링 로직은 하위 모듈에 위임한다.

"""Per-turn CLI command execution matrix, snapshot recorder, and rubric scorer."""

from __future__ import annotations

from pathlib import Path

CLI_MATRIX_VERSION = "1.0.0"
SCHEMA_VERSION = 1
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG_PATH = REPO_ROOT / "catalog" / "bin-cli-catalog.json"
DEFAULT_SNAPSHOT_SCHEMA_PATH = REPO_ROOT / "schemas" / "cli-turn-snapshot.v1.schema.json"
DEFAULT_RUBRIC_DOC_PATH = REPO_ROOT / "docs" / "experiment-rubric.md"
