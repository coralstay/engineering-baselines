---
title: pmbok-8th-principles-and-domains
description: PMI PMBOK Guide 8th Edition (ANSI/PMI 99-001-2025) 6대 핵심 원칙, 7대 성과영역, 40개 비강제 프로세스 기준 요약
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# PMBOK Guide 8th Edition (`ANSI/PMI 99-001-2025`) — 프로젝트 관리 기준서

> **공식 원천**: [PMI — PMBOK® Guide Standards](https://www.pmi.org/standards/pmbok) · 표준 번호 `ANSI/PMI 99-001-2025` · 보유 서지 `ISBN 9781628258295` *(로컬 원본은 `freeride` 비공개 격리 영역 관리)*
> **저작권 원칙**: 본 문서는 PMI 저작권 보호 원문을 복제하지 않고, PMBOK 8th Edition의 공개 표준 골격(6대 원칙 · 7대 성과영역 · 5개 포커스 영역)을 자체 엔지니어링 워크플로 기준으로 재구성한 독자 요약서입니다.

---

## 1. PMBOK 7th Edition vs 8th Edition 핵심 구조 변화

| 구분 | PMBOK 7th Edition (2021) | PMBOK 8th Edition (2025, `ANSI/PMI 99-001-2025`) | 기준잡기 관점 의의 |
| :--- | :--- | :--- | :--- |
| **원칙 (Why)** | 12개 프로젝트 관리 원칙 | **6개 핵심 원칙**으로 압축·명료화 | 의사결정 시 즉시 대조 가능한 간결한 행동 규범 |
| **성과영역 (What)** | 8개 성과영역 | **7개 성과영역** (`Governance · Scope · Schedule · Finance · Stakeholders · Resources · Risk`) | 책임 경계(거버넌스)와 측정 항목을 기능 단위로 명확화 |
| **실행 프로세스 (How)** | 프로세스 그룹을 별도 부록으로 분리 | **5개 포커스 영역** 아래 **40개 비강제(Non-prescriptive) 프로세스** 재통합 | 예측형·애자일·하이브리드 모두에 적용 가능한 실행 체크포인트 복원 |

---

## 2. 6대 핵심 원칙 (Core Principles — "Why")

| # | 공식 원칙명 | 엔지니어링 작업장 적용 기준 |
| :-: | :--- | :--- |
| **1** | **Adopt a Holistic View** *(전체론적 관점 채택)* | 단일 파일·단일 저장소만 고치지 않고 워크스페이스 전체 의존성(`repos.tsv`, `links.tsv`, 상위 파이프라인)과의 연쇄 영향을 함께 검토한다. |
| **2** | **Focus on Value** *(가치 집중)* | 기술 과시나 불필요한 추상화 대신 실제 병목·불편을 해소하고 검증 가능한 결과를 내는 작업에 집중한다. |
| **3** | **Embed Quality Into Processes and Deliverables** *(프로세스·산출물 내재화 품질)* | 사후 수동 검수에 기대지 않고 린터·테스트·커버리지·훅·서명 게이트로 품질을 파이프라인 내부에 내장한다. |
| **4** | **Be an Accountable Leader** *(책임 있는 리더십)* | 저장소별 단일 담당자(`dev-toolchain workspace owner`)와 사람/AI 서명 키 분리로 모든 변경의 책임 주체를 명확히 남긴다. |
| **5** | **Integrate Sustainability Within All Project Areas** *(전 영역 지속가능성 통합)* | 장기 유지보수성(표준 라이브러리 우선, 문서-코드 동기화, 드리프트 방지)과 운영 비용 지속가능성을 설계 초기부터 반영한다. |
| **6** | **Build an Empowered Culture** *(권한 위임·신뢰 문화)* | 명확한 완료 조건(AC)과 안전한 가드레일(dry-run, 격리 worktree)을 제공해 사람과 에이전트가 자율적으로 검증·실행하게 한다. |

---

## 3. 7대 성과영역 (Performance Domains — "What")

| # | 성과영역 | 핵심 통제 대상 | 측정·확인 신호 (Verify) |
| :-: | :--- | :--- | :--- |
| **1** | **Governance** *(거버넌스)* | 의사결정 권한, 저장소 담당, 승인 게이트, 규칙 변경 절차 | `repos.tsv` 담당 일치, ADR/결정 기록, 사람 승인 서명 커밋 |
| **2** | **Scope** *(범위)* | 포함 대상(In-Scope)과 의도적 제외 경계(Out-of-Scope / `Limit`) | 태스크 카드 AC 충족률, 범위 이탈 변경 `0건` |
| **3** | **Schedule** *(일정)* | 작업 순서, 마일스톤, 선후 의존성, 블로커 해소 | `Backlog.md` 상태 전이, 마일스톤 완료 기준 달성 |
| **4** | **Finance** *(재무·비용)* | 인프라·API·토큰·시간·유지보수 비용 통제 | 비용 상한선 준수, 불필요한 상시 데몬/자동호출 제거 |
| **5** | **Stakeholders** *(이해관계자)* | 사용자(요청자), 저장소 담당 에이전트, 외부 공개 열람자 | 명확한 보고, 모호한 의사결정 사전 합의(`Why·How·Verify·Limit`) |
| **6** | **Resources** *(자원)* | 개발 환경, 런타임, CLI 툴체인, 레퍼런스 코퍼스, 에이전트 세션 | `dev-toolchain` 고정 버전, `freeride/references/` SSOT |
| **7** | **Risk** *(리스크)* | 보안/시크릿 유출, 저작권 침해, 할루시네이션, 데이터 손실, 회귀 | `gitleaks`/정화 필터, URL 실측 검증, 2단계 파괴 방지(`--apply`) |

---

## 4. 5개 프로젝트 포커스 영역 (40개 비강제 프로세스 실행 흐름)

1. **Initiating / Framing** *(착수·정의)*: 문제 배경(`Why`) 정의, 프로젝트 헌장(Charter) 작성, 이해관계자·담당 식별.
2. **Planning** *(계획)*: 범위·WBS/태스크 분해, 검증 기준(`Verify`)과 제약(`Limit`) 수립, 리스크 식별.
3. **Executing** *(실행)*: 격리 작업공간 구현, 산출물 작성, 표준/체크리스트 준수.
4. **Monitoring & Controlling** *(감시·통제)*: 자동 테스트·린트·감사 실행, 드리프트 교정, 변경 통제.
5. **Closing** *(종료)*: 최종 검증 보고, 서명 커밋·푸시, 교훈(Lesson Learned) 및 스냅샷 보관.
