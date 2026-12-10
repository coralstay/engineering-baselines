---
title: pmbok-8th-principles-and-domains
description: PMBOK Guide 8th Edition(ANSI/PMI 99-001-2025, 335p) 원서 기반 6대 원칙·5대 Focus Areas·7개 성과 도메인·40개 프로세스 전체 매트릭스 및 Appendix X3 AI 기준
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# PMBOK® Guide 8th Edition (`ANSI/PMI 99-001-2025`) — 원서 기반 원칙·도메인·40개 프로세스 기준서

> **근거 원서 (로컬 `raw/PMBOK-8th.pdf`, `.gitignore` 격리)**
> - **서명**: *The Standard for Project Management and A Guide to the Project Management Body of Knowledge (PMBOK® Guide) — Eighth Edition*
> - **표준 번호 / 발행**: **`ANSI/PMI 99-001-2025`** · Project Management Institute (PMI), ©2025
> - **서지 정보**: ISBN `978-1-62825-829-5` (paperback) · ISBN `978-1-62825-830-1` (ebook) · 총 `335쪽` · `SHA-256: 11aeba538850...` (Google Drive `drive:072` 동일 원본)
> - **공식 안내처**: [PMI — PMBOK® Guide](https://www.pmi.org/standards/pmbok)
> - **저작권 원칙**: 원서 PDF(`raw/PMBOK-8th.pdf`, p.4 저작권 고지: 개인 사용 한정·재배포/복제 및 AI 학습 금지)는 `.gitignore`로 Git에서 영구 격리하며, 본 문서는 원서의 정확한 구조·표·프로세스 명칭을 근거로 독자 작성한 엔지니어링 요약 기준서입니다.

---

## 1. PMBOK® Guide 8th Edition의 4대 개정 축 (`Preface`, PDF p.6~7)

원서 `Preface`에 따르면 8판은 약 `48,000`건의 실무 데이터 포인트와 2차례 공개 피드백(`12,000+` 코멘트)을 토대로 다음 4가지를 핵심 개정했습니다.

1. **핵심 용어·개념 현대화 (`Part 1 §1.2`, PDF p.19)**: `Project`(가치 창출을 위해 고유 맥락에서 수행하는 일시적 이니셔티브), `Project Management`(의도한 가치를 충족·초과하기 위한 활동; 단 *gold plating*이나 *scope creep* 용인이 아닌 가치 중심 의사결정 강조), `Outcome`(혜택/역효과) vs `Output`(산출물) 명확 구분.
2. **원칙 정제 (`Part 1 §3`, PDF p.8~9)**: 7판의 12개 원칙을 중복·혼동을 제거한 **6개 실행 중심 원칙(Project Management Principles)** 으로 통합.
3. **프로세스 그룹의 재해석 — `5 Project Management Focus Areas` (`Part 1 §4.5`, PDF p.7, p.9)**: 과거의 경직된 `Process Groups`를 공식 프로세스뿐 아니라 유연한 실무·정책으로 충족하는 **5대 포커스 영역**(`Initiating`, `Planning`, `Executing`, `Monitoring and Controlling`, `Closing`)으로 재정의.
4. **성과 도메인 개편 및 40개 프로세스 통합 (`Part 2 §2`, PDF p.10, p.83~84)**: **7개 성과 도메인(Project Management Performance Domains)** 으로 통합하고, 도메인별 `Key Concepts` · `Processes (40개)` · `Tailoring Considerations` · `Interactions With Other Domains` · `Check Results(성과 중심 검증)` 5단 구조로 일관화.

---

## 2. Part 1 — 6대 프로젝트 관리 원칙 (`Part 1 §3.3~3.8`, PDF p.8~9)

| # | 원서 원칙명 (`Part 1 §3`) | 핵심 지향점 | `coralstay` 적용 기준 |
| :-: | :--- | :--- | :--- |
| **1** | **Adopt a Holistic View** (`§3.3`) | 시스템 전체 관점 — 프로젝트·제품·조직 환경·상호의존성 통합 파악 | 저장소 단위가 아닌 전체 `~/githubs` 파이프라인 토폴로지 기준 판단 |
| **2** | **Focus on Value** (`§3.4`) | 단순 산출물(`Output`) 완료가 아니라 의도된 결과(`Outcome`)와 가치 전달 집중 | 태스크 완료 시 “코드 작성”이 아닌 “문제 해결 실측 근거(`Verify`)” 요구 |
| **3** | **Embed Quality Into Processes and Deliverables** (`§3.5`) | 사후 검사가 아니라 프로세스와 산출물 자체에 품질 내재화 | `req-lint` · `cli-audit` · `source-header` · `agile-hooks`를 실행 경로에 물리 결합 |
| **4** | **Be an Accountable Leader** (`§3.6`) | 명확한 책임 귀속, 투명한 의사결정, 윤리적 거버넌스 | `dev-toolchain workspace owner` 저장소 단일 담당 + Secure Enclave 서명 신원 분리 |
| **5** | **Integrate Sustainability Within All Project Areas** (`§3.7`) | 경제·사회·환경·운영 지속 가능성 내재화 (`Figure 3-7 Sustainability Pyramid`) | `$1` 태스크 상한, `$30` 월 클라우드 상한, 불필요한 LLM/백그라운드 데몬 배제 |
| **6** | **Build an Empowered Culture** (`§3.8`) | 명확한 경계·권한·피드백 루프 속에서 자율 실행과 학습 문화 조성 | 격리 `git worktree` 자율 구현 + 독립 판정 + `troubleshooting` 무비난 RCA 축적 |

---

## 3. Part 2 — 7개 성과 도메인 × 5대 Focus Areas × 40개 프로세스 전체 매트릭스 (`Table 2-1`, PDF p.84)

아래 40개 프로세스는 `raw/PMBOK-8th.pdf` **Table 2-1 (p.84)** 및 **List of Figures (`Figure 2-3 ~ Figure 2-53`, p.14~15)** 에서 전수 대조한 8판 원서 정본 목록입니다.

| 성과 도메인 (`Part 2 §2`) | `Initiating` (2) | `Planning` (17) | `Executing` (7) | `Monitoring & Controlling` (13) | `Closing` (1) | 합계 |
| :--- | :--- | :--- | :--- | :--- | :--- | :-: |
| **2.1 Governance** | • `Initiate Project or Phase` | • `Integrate and Align Project Plans`<br>• `Plan Sourcing Strategy` | • `Manage Project Execution`<br>• `Manage Quality Assurance`<br>• `Manage Project Knowledge` | • `Monitor and Control Project Performance`<br>• `Assess and Implement Changes` | • `Close Project or Phase` | **9** |
| **2.2 Scope** | — | • `Plan Scope Management`<br>• `Elicit and Analyze Requirements`<br>• `Define Scope`<br>• `Develop Scope Structure` | — | • `Monitor and Control Scope`<br>• `Validate Scope` | — | **6** |
| **2.3 Schedule** | — | • `Plan Schedule Management`<br>• `Develop Schedule` | — | • `Monitor and Control Schedule` | — | **3** |
| **2.4 Finance** | — | • `Plan Financial Management`<br>• `Estimate Costs`<br>• `Develop Budget` | — | • `Monitor and Control Finances` | — | **4** |
| **2.5 Stakeholders** | • `Identify Stakeholders` | • `Plan Stakeholder Engagement`<br>• `Plan Communications Management` | • `Manage Stakeholder Engagement`<br>• `Manage Communications` | • `Monitor Stakeholder Engagement`<br>• `Monitor Communications` | — | **7** |
| **2.6 Resources** | — | • `Plan Resource Management`<br>• `Estimate Resources` | • `Acquire Resources`<br>• `Lead the Team` | • `Monitor and Control Resourcing` | — | **5** |
| **2.7 Risk** | — | • `Plan Risk Management`<br>• `Identify Risks`<br>• `Perform Risk Analysis`<br>• `Plan Risk Responses` | • `Implement Risk Responses` | • `Monitor Risks` | — | **6** |
| **합계** | **2** | **17** | **7** | **13** | **1** | **40** |

---

## 4. 테일러링 (`Part 2 §3`, PDF p.11, p.166) · 산출물 (`§4`) · 도구 (`§5`)

- **4단계 테일러링 프로세스 (`§3.4`, `Figure 3-1 ~ 3-4`)**:
  1. `Select Initial Development Approach` (예측형 Predictive / 적응형 Adaptive / 하이브리드 Hybrid — `Part 1 §4.2`)
  2. `Tailor for the Organization` (조직 거버넌스·표준·규제 반영)
  3. `Tailor for the Project` (프로젝트 규모·복잡도·리스크·산출물 특성에 맞게 조정)
  4. `Implement Ongoing Improvement` (지속적 피드백·회고를 통한 반복 개선)
- **핵심 산출물(`§4 Inputs and Outputs`, 알파벳순)**: `Backlog` *(p.170)*, `Business case` *(p.171)*, `Project charter` & `Project scope statement` (`Table 4-1`, *p.181*), `Project management plan` *(p.178)*, `Risk breakdown structure (RBS)` (`Figure 4-5`, *p.186*: Technical · Management · Commercial · External 4대 리스크 원천).

---

## 5. `Appendix X3: Artificial Intelligence` — AI 도입 3단계와 책임 원칙 (`PDF p.273~278`)

PMBOK 8판은 **부록 X3**에서 프로젝트 관리 내 AI(특히 LLM/GenAI)의 적용 경계를 **`Complexity × Human Interaction` 3단계 스펙트럼(`Figure X3-2`, PDF p.277)** 으로 명확히 구분합니다.

| 단계 (`Figure X3-2`) | 사람 개입 수준 | 원서 대표 활용 영역 (`Table X3-1`, PDF p.276~277) | `coralstay` 적용 경계 |
| :--- | :--- | :--- | :--- |
| **1. `Automation`** | 낮음 (규칙·자동 실행) | 자동 보고·프로세스 자동화·실시간 베이스라인 모니터링·작업 추적·미팅 요약·규칙 기반 완화 실행 | 무-LLM 결정론적 CLI(`req-lint`, `cli-audit`, `source-header`, `dev-toolchain`) 및 정적 훅 우선 |
| **2. `Assistance`** | 중간 (초안·제안 보조) | 계획 예측 분석·조기 경보 신호·리스크 영향 분석·동적 일정/충돌 해소 제안·협업 아이디어 정리 | 격리 에이전트의 태스크 초안·코드 구현·RCA 초안 생성 (반드시 후속 게이트 검증) |
| **3. `Augmentation`** | 높음 (사람 최종 판단 증강) | 범위/일정/비용 베이스라인 트레이드오프 최적화·리스크 식별/ROI 분석·이해관계자 소통 맞춤화 | 아키텍처 분기(`Why·How·Verify·Limit`), Touch ID 계획 승인 및 최종 PR 병합은 **사람 전담** |

### 책임 있는 AI 활용 5대 기준 (`§X3.3`, PDF p.278)
1. **Reliability (신뢰성)**: AI 출력은 편향·오류·무관한 내용이 섞일 수 있으므로 반드시 **검증(check & validate)** 해야 합니다.
2. **Safety (안전성)**: 적절한 설계·테스트·모니터링으로 요구 안전 수준을 보장합니다.
3. **Transparency (투명성)**: 데이터 처리·알고리즘·의사결정 근거를 투명하게 기록·공유합니다.
4. **Copyright (저작권)**: 입력 데이터 및 생성 결과물의 저작권 규정과 사람의 기여도를 엄격히 준수합니다.
5. **Sustainability (지속가능성)**: 매 AI 호출이 소비하는 전력·자원 비용을 고려해 꼭 필요한 작업에만 투입합니다.
