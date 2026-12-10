---
title: pmbok-8th-backlog-and-adr-mapping
description: PMBOK Guide 8th Edition(Table 2-1 40개 프로세스·Section 4 Backlog·Table 4-1·Figure 4-5 RBS·Appendix X3)과 coralstay Backlog.md/ADR/Agent OS 매핑
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# PMBOK® Guide 8th Edition ⟷ `Backlog.md` · ADR · Agent OS 실무 매핑

> **근거 원서**: `raw/PMBOK-8th.pdf` (*PMBOK® Guide 8th Edition*, `ANSI/PMI 99-001-2025`, 335쪽) — `Table 2-1`(p.84), `Section 4: Backlog`(p.170), `Table 4-1`(p.181), `Figure 4-5: RBS`(p.186), `Appendix X3`(p.273~278)

---

## 1. `5 Project Management Focus Areas` ⟷ `coralstay` 작업 수명주기 매핑

| Focus Area (`Part 1 §4.5`) | 원서 핵심 프로세스 (`Table 2-1`, p.84) | `coralstay` 대응 단계 및 게이트 | 산출물 |
| :--- | :--- | :--- | :--- |
| **1. `Initiating`** | `Initiate Project or Phase`, `Identify Stakeholders` | 신규 저장소·마일스톤 착수 시 프로젝트 헌장(`Table 4-1`) 작성 및 `repos.tsv` 담당(`Steward`) 확정 | `project-charter` 템플릿, `dev-toolchain workspace owner` |
| **2. `Planning`** | `Integrate and Align Project Plans`, `Elicit and Analyze Requirements`, `Define Scope`, `Develop Scope Structure`, `Develop Schedule`, `Develop Budget`, `Identify Risks` 등 (17개) | 요구사항 린트(`req-lint`), `Why · How · Verify · Limit` 의사결정 승인, `Backlog.md` 태스크 카드 및 위상 정렬(`work-order`) 확정, **Touch ID 계획 승인 커밋** | `backlog/tasks/task-*.md`, `SRS`/`RTM`, ADR |
| **3. `Executing`** | `Manage Project Execution`, `Manage Quality Assurance`, `Manage Project Knowledge`, `Acquire Resources`, `Lead the Team`, `Implement Risk Responses` (7개) | 격리 `git worktree` 스폰(`agent-orchestrator`), TDD·`source-header`·`cli-audit` 내재화 구현 | 격리 태스크 브랜치 서명 커밋 (`Task-Id`·`AI-Agent` 트레일러) |
| **4. `Monitoring & Controlling`** | `Monitor and Control Project Performance`, `Assess and Implement Changes`, `Monitor and Control Scope`, `Validate Scope`, `Monitor Risks` 등 (13개) | 독립 `Verdict` 판정, `agile-hooks` 설정 변조 차단, `dev-toolchain` 드리프트 검사, `krayctl` eBPF 실측 및 `$1`/`$30` 비용 게이트 감시 | `Verdict` 로그, `workspace status`, `[VERDICT]` 텔레메트리 |
| **5. `Closing`** | `Close Project or Phase` | 사람 최종 리뷰·PR 병합, 작업 프로세스 회수, 실패·교훈(`troubleshooting` RCA · `central-docs` 수동 스냅샷) 기록 | 병합된 `main` 커밋, RCA 문서, `central-docs` 스냅샷 |

---

## 2. 7개 성과 도메인 ⟷ 워크스페이스 도구·원장 1:1 매핑

| 성과 도메인 (`Part 2 §2`) | 원서 `Check Results` 지향 가치 (`Table 2-5~2-11`) | `coralstay` 구체 구현 수단 |
| :--- | :--- | :--- |
| **2.1 Governance** | 전략·의사결정·변경 통제가 가치 전달과 정렬됨 | `technical-decision-framework`(`Why·How·Verify·Limit`), `upkeep` Touch ID/AI 서명 분리, `dev-toolchain/workspace/repos.tsv` 단일 담당 규칙 |
| **2.2 Scope** | 명시적 범위 경계와 제외 항목(`Project exclusions`, p.180)으로 `scope creep` 차단 | `requirements-engineering` (`req-lint` · `SRS` · `RTM`), `Backlog.md` 태스크 인수 기준(AC), `Table 4-1` Scope Statement |
| **2.3 Schedule** | 작업 의존성과 인도 리듬(Cadence)이 투명하게 정렬됨 | `work-order` 위상 정렬 DAG, `Backlog.md` 마일스톤·의존성 필드 |
| **2.4 Finance** | 예산 기준선(`BAC`)과 지출이 사전 승인 상한 내에 통제됨 | `agent-orchestrator` 태스크당 `$1` 하드 상한, `react-next-spring-...` 월 `$30` Spot 비용 게이트 (`cost-guard.sh`) |
| **2.5 Stakeholders** | 이해관계자 기대·피드백·소통 채널이 투명하게 유지됨 | GitHub 프로필 대문(`coralstay`), `central-docs` 공개 원장, `ask_question` 명세 확인 절차 |
| **2.6 Resources** | 실행 환경·도구·권한·에이전트 자원 배분이 재현 가능함 | `dev-toolchain`(`.tool-versions` · `@oss` 48종), `bin/` 57종 허브, 격리 `git worktree` 자원 회수 |
| **2.7 Risk** | 위협·기회를 `RBS` 4분류(`Figure 4-5`, p.186)로 조기 식별·대응 | **Technical**(eBPF 실측·변이 테스트), **Management**(문맥 오염 `kill -9` 회수), **Commercial**(오프라인 번들·무료 로컬 우선), **External**(저작권 `raw/` 격리·`gitleaks`·`trivy`) |

---

## 3. `Appendix X3 (AI)` 3단계 스펙트럼의 Agent OS 배치 기준 (`Figure X3-2`, PDF p.277)

PMBOK 8판 `Appendix X3`의 **`Automation` ➔ `Assistance` ➔ `Augmentation`** 분류와 `§X3.3` 책임 5원칙을 `coralstay` 파이프라인의 *"어디에 LLM을 꽂고 어디에 무-LLM 도구를 둘 것인가"* 기준으로 직접 채택합니다.

1. **`Automation` (무-LLM 결정론적 자동화 — 최우선)**:
   - 문법·추적성 린트(`req-lint`), CLI 계약 감사(`cli-audit`), 머리말·주석 린트(`source-header`), 바이트 채점(`omnivim check`), 심링크/런타임 드리프트 검사(`dev-toolchain`), 서명·훅 게이트(`agile-hooks`, `git-commit-tool`).
   - **원칙**: 결정론적으로 판정 가능한 규칙에는 LLM을 넣지 않습니다(`§X3.3 Sustainability & Reliability`).
2. **`Assistance` (격리 LLM 보조 — 반드시 검증 게이트 통과)**:
   - 원서·코드 초안 요약, 코드 스켈레톤/테스트 초안 작성, 장애 RCA 초안 정리.
   - **원칙**: AI 출력은 오류·환각이 포함될 수 있으므로(`§X3.3 Reliability`) 반드시 `Automation` 게이트와 단위 테스트로 검증합니다.
3. **`Augmentation` (사람의 최종 의사결정 증강 — 위임 금지)**:
   - 범위 제외(`Project exclusions`) 확정, 아키텍처 트레이드오프 결정(`Why · How · Verify · Limit`), Touch ID 계획 승인, 최종 `main` PR 병합 및 공개 배포.
   - **원칙**: 책임 귀속(`Principle 4: Be an Accountable Leader`)과 저작권/보안 경계(`§X3.3 Copyright & Safety`)는 사람이 최종 승인합니다.
