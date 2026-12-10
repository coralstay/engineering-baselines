---
title: pmbok-8th-backlog-and-adr-mapping
description: PMBOK 8th 7대 성과영역을 Backlog.md, ADR, 서명 분리 및 Agent OS 워크플로에 매핑한 운영 기준
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# PMBOK 8th ↔ `coralstay` 실전 운영 매핑 기준

이 문서는 PMBOK 8th의 추상 원칙을 실제 터미널·Git·태스크 도구에 1:1로 고정하는 운영 규약입니다.

## 1. 성과영역별 도구 및 불변식 매핑

| PMBOK 8th 성과영역 | 로컬 실전 도구 / 원장 | 강제 불변식 (MUST) |
| :--- | :--- | :--- |
| **Governance** | `dev-toolchain workspace owner`, `upkeep` | 저장소당 단일 담당 에이전트; 비담당 저장소는 `backlog draft create`만 작성 |
| **Scope** | `Backlog.md` 태스크 카드, `req-lint` | 1장 카드 = 1개 검증 가능한 목표; 구현 전 `Limit`(안 하는 것) 명시 |
| **Schedule** | `Backlog.md` 마일스톤, `update_steps` | 선행 검증 게이트 통과 전 다음 단계 착수 금지 |
| **Finance** | 로컬 우선 실행, 수동 온디맨드 수집(`central-docs`) | 상시 불필요한 외부 유료 API 폴링·백그라운드 알림 금지 |
| **Stakeholders** | `Why · How · Verify · Limit` 의사결정 프레임워크 | 기술 분기·정책 변경 시 4단 프레임워크로 사전 제시 후 확정 |
| **Resources** | `dev-toolchain` + `bin/` + `freeride/references/` | 실행 도구와 참조 문서는 SSOT 심볼릭 링크·레지스트리로 단일화 |
| **Risk** | `source-header lint`, `central-docs` 정화, 2단계 `--apply` | 파괴적/외부 공개 작업 전 dry-run + 시크릿·저작권·URL 실측 감사 필수 |

## 2. 의사결정 기록 최소 기준

1. **단발성 수정** (1~2단계, 명확한 버그): 커밋 메시지 + 테스트 통과로 종결.
2. **구조·정책·기술 선택 분기**: `Why · How · Verify · Limit` 제시 → 합의 → ADR/커밋 기록.
3. **신규 저장소 신설**: [프로젝트 헌장 템플릿](../../templates/project-charter-pmbok8-template.md) 7개 성과영역 확인 → `repos.tsv` 등록 → 대문 연동.
