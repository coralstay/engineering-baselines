---
title: swebok-v4-lifecycle-quality-gates
description: SWEBOK v4.0 18개 KA를 개발 생애주기(착수·설계·구현·검증·운영) 품질 게이트로 변환한 실전 점검표
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# SWEBOK v4.0 생애주기 품질 게이트 체크리스트

SWEBOK v4.0의 18개 지식 영역을 **실제 커밋·PR·릴리즈 시점의 결정론적 게이트**로 매핑한 기준표입니다.

## 1. 단계별 필수 게이트

| 생애주기 단계 | 연관 SWEBOK KA | 필수 산출물 (Artifact) | 기계 검증 게이트 (Verify) |
| :--- | :--- | :--- | :--- |
| **1. 문제 정의 · 요구사항** | KA 01, 11, 15 | EARS 문장, 수용 기준(AC), `Why · How · Verify · Limit` | `req-lint` (모호어 0건 · RTM 누락 0건) |
| **2. 아키텍처 · 상세 설계** | KA 02, 03, 13, 16, 17 | ADR / 설계 문서, 단방향 계층 경계, 보안 위협 경계 | 계층 의존성 테스트, `source-header lint --strict` |
| **3. 구현 · 형상 고정** | KA 04, 08, 14 | 소스 코드(Python 3.9+ stdlib 등), 고정 의존성/링크 | `ruff check`, `vulture`, `dev-toolchain` 워크스페이스 테스트 |
| **4. 검증 · 품질 보증** | KA 05, 12, 18 | 단위·통합·E2E 테스트, CLI 계약 검증 | `pytest --cov-branch`, `cli-audit`, URL/링크 생존 검증 |
| **5. 운영 · 관측 · 유지보수** | KA 06, 07, 09, 10 | 서명 커밋(`ai-antigravity` / `human`), 변경 기록, 장애 재현 | `git log --show-signature`, `central-docs` 수동 스냅샷, `krayctl` |

## 2. 릴리즈 전 자가 감사 체크리스트

- [ ] **KA 01 (요구사항)**: 완료 조건(AC)이 테스트 가능한 참/거짓 기준으로 적혀 있는가?
- [ ] **KA 02 (아키텍처)**: 대안 비교와 의도적 비대상 범위(`Limit`)가 명시되어 있는가?
- [ ] **KA 04 (구현)**: 모든 소스·테스트 파일에 `source-header` 4절(`[왜] [동작] [확인] [한계]`)이 근거 사실만 담아 적혀 있는가?
- [ ] **KA 05 (테스트)**: 핵심 정상 경로뿐 아니라 오류·경계·보안 이탈(예: 경로 이탈, 잘못된 인자) 케이스를 검증하는가?
- [ ] **KA 08 (형상 관리)**: 하드코딩된 절대 경로(`/Users/<user>`)나 임시 캐시 파일이 커밋에 섞이지 않았는가?
- [ ] **KA 13 (보안)**: 개인키·API 토큰·PII·저작권 보호 원문 PDF가 저장소에 포함되지 않았는가?
- [ ] **KA 14 (전문가 윤리)**: 확인하지 않은 사실은 추측하지 않고 `미검증`으로 명시했는가?
