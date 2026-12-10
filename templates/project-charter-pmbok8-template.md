---
title: project-charter-pmbok8-template
description: PMBOK Guide 8th Edition Table 4-1(PDF p.181) Project Charter 12요소 · Project Scope Statement 4요소 및 Figure 4-5 RBS 기반 프로젝트 헌장 템플릿
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# 프로젝트 헌장 & 범위 기술서 템플릿 (PMBOK® Guide 8th Edition · `Table 4-1`)

> **원서 근거**: `raw/PMBOK-8th.pdf` — `Table 4-1. Elements of the Project Charter and Project Scope Statement` (PDF p.181) · `Figure 4-5. Risk Breakdown Structure` (PDF p.186) · `Part 1 §4.2 Development Approaches` (PDF p.60)
> **사용 시점**: 신규 저장소 개설, 대형 마일스톤 착수, 또는 아키텍처 전면 개편 전 `Initiating` / `Planning` Focus Area에서 작성해 승인받습니다.

---

## Part A. Project Charter — 12대 필수 요소 (`Table 4-1`, 좌열)

### 1. Project Purpose (프로젝트 목적 · `Why`)
- **해결하려는 문제와 창출 가치 (`Value` / `Outcome`)**: `<단순 산출물(Output)이 아니라 달성할 구체적 결과(Outcome)를 2~3문장으로 기술>`

### 2. Measurable Project Objectives and Related Success Criteria (측정 가능한 목표 및 성공 기준 · `Verify`)
| 목표 ID | 측정 가능한 목표 | 성공 판정 기준 (정량 지표 / 게이트) |
| :--- | :--- | :--- |
| `OBJ-01` | `<목표>` | `<예: unittest 100% 통과, cli-audit --strict exit 0>` |
| `OBJ-02` | `<목표>` | `<예: p99 지연 < 50ms, BROKEN URL = 0>` |

### 3. High-Level Requirements (상위 요구사항)
- `HLR-01`: `<MUST/SHOULD 규범 동사로 작성 — 상세화 시 requirements-engineering SRS로 이관>`
- `HLR-02`: `<상위 기능/비기능 요건>`

### 4. High-Level Project Description, Boundaries, and Key Deliverables (상위 설명 · 경계 · 핵심 산출물 · `How` / `Limit`)
- **개발 접근법 (`Part 1 §4.2`)**: `[ ] Predictive` / `[ ] Adaptive` / `[x] Hybrid`
- **시스템/저장소 경계**: `<대상 저장소 경로, 소유자(dev-toolchain workspace owner), 연동 인터페이스>`
- **핵심 인도물(Key Deliverables)**:
  1. `<핵심 코드 / CLI / 문서>`
  2. `<자동 검증 테스트 / 체크리스트>`

### 5. Overall Project Risk (전반적 프로젝트 리스크 — `Figure 4-5` RBS 4분류)
| RBS Level 1 분류 (`Figure 4-5`) | 식별된 핵심 리스크 | 완화/대응 전략 |
| :--- | :--- | :--- |
| **1. Technical Risk** | `<기술·인터페이스·추정 불확실성>` | `<프로토타입·결정론적 테스트 게이트>` |
| **2. Management Risk** | `<범위 팽창·세션 문맥 오염·자원 경합>` | `<Backlog.md 격리·단일 저장소 담당>` |
| **3. Commercial Risk** | `<외부 의존성·API 비용·벤더 종속>` | `<표준 라이브러리·오프라인 번들 우선>` |
| **4. External Risk** | `<저작권·라이선스·보안 규제>` | `<raw/ .gitignore 격리·gitleaks·AGPL 준수>` |

### 6. Summary Milestone Schedule (요약 마일스톤 일정)
| 마일스톤 | 목표 일자 | 완료 증거 (Artifact) |
| :--- | :--- | :--- |
| `M1. 착수 & 명세 확정` | `YYYY-MM-DD` | 헌장 승인 + `req-lint --strict` 통과 |
| `M2. 구현 & 단위 검증` | `YYYY-MM-DD` | 테스트 100% 통과 + `source-header lint --strict` |
| `M3. 배포 & 종료` | `YYYY-MM-DD` | 서명 커밋 푸시 + `dev-toolchain` 동기화 |

### 7. Preapproved Financial Resources (사전 승인 예산·비용 상한)
- **에이전트 호출 예산 상한**: `<예: 태스크당 $1 이하>`
- **인프라/클라우드 예산 상한**: `<예: 월 $0 (로컬) 또는 $30 Spot 하드 게이트>`

### 8. Key Stakeholder List (핵심 이해관계자 목록)
| 이해관계자 / 역할 | 책임 및 관심사 | 소통 채널 |
| :--- | :--- | :--- |
| `coralstay (Sponsor / Owner)` | 최종 가치 판단 · Touch ID 계획 승인 · PR 병합 | GitHub · 로컬 터미널 |
| `Steward Agent (antigravity / claude)` | 할당 저장소 구현 · 결정론적 게이트 검증 · 서명 커밋 | `Backlog.md` · Git 커밋 |

### 9. Project Approval Requirements (프로젝트 승인 요건)
- **성공 판정 기준**: `<OBJ-01..N 전수 충족 + 모든 자동 게이트 exit 0>`
- **최종 승인권자**: `<Sponsor / Owner (Touch ID / human 서명)>`

### 10. Project Exit Criteria (프로젝트 종료 · 중단 기준)
- **정상 종료(`Close Project or Phase`)**: 모든 필수 인도물 병합, 워크스페이스 등록, 잔여 임시 자원 회수 완료.
- **조기 중단(`Early termination`, PDF p.86)**: 핵심 가정이 반증되거나 사전 승인 비용/리스크 임계치 초과 시 사유를 ADR/RCA로 기록 후 중단.

### 11. Assigned Project Manager, Responsibility, and Authority Level (지정 담당자 · 책임 · 권한 수준)
- **지정 담당(`dev-toolchain workspace owner`)**: `<antigravity | claude | human>`
- **권한 경계**: 할당 저장소 내 커밋·검증 수행 허용; 타 담당 저장소는 `backlog draft`만 생성; 원격 `push` 및 최종 병합은 사람 승인.

### 12. Name and Authority of Sponsor Authorizing the Charter (헌장 승인권자)
- **승인권자 / 일자**: `<이름 또는 coralstay>` / `YYYY-MM-DD`

---

## Part B. Project Scope Statement — 4대 상세 요소 (`Table 4-1`, 우열 · PDF p.180~181)

> 프로젝트 진행에 따라 헌장의 상위 내용을 점진적으로 구체화(Progressively Elaborated)합니다.

1. **Project Scope Description (프로젝트 범위 상세 설명)**: `<제품·CLI·문서의 세부 기능 및 특성>`
2. **Project Deliverables (검증 가능한 구체적 인도물 목록)**: `<파일 경로·CLI 명령명·테스트 스위트·문서 목록>`
3. **Acceptance Criteria (인수 기준)**: `<인도물 승인 전 반드시 충족해야 하는 검증 조건 및 실행 명령>`
4. **Project Exclusions (명시적 제외 범위 — Out of Scope)**: `<의도적으로 이번 범위에서 제외하는 항목을 명확히 선언해 scope creep 차단>`
