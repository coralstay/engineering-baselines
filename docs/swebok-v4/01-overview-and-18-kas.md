---
title: swebok-v4-overview-and-18-kas
description: IEEE SWEBOK Version 4.0 18개 지식 영역(KA) 전체 기준 요약 및 coralstay 워크스페이스 저장소 매핑
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# SWEBOK Version 4.0 (IEEE Computer Society) — 18개 지식 영역 기준서

> **공식 원천**: [IEEE Computer Society — SWEBOK Version 4.0](https://www.computer.org/education/bodies-of-knowledge/software-engineering/v4) · [SWEBOK 메인 페이지](https://www.computer.org/education/bodies-of-knowledge/software-engineering)
> **저작권 원칙**: 본 문서는 IEEE 저작권 보호 PDF 원문을 복제하지 않고, SWEBOK v4.0의 공식 18개 Knowledge Area(KA) 구조를 바탕으로 `coralstay` 워크스페이스에서 적용하는 자체 엔지니어링 기준과 저장소 매핑을 정리한 독자 기준서입니다.

---

## 1. SWEBOK v4.0의 핵심 변화 (v3.0 대비)

SWEBOK v4.0은 v3.0의 15개 지식 영역에서 현대 소프트웨어 공학 실무를 반영해 **3개 지식 영역을 독립 신설**하여 총 **18개 Knowledge Areas (KAs)** 체계를 확립했습니다.

1. **KA 02. Software Architecture *(v4.0 신설)***: 과거 Design 하위였던 아키텍처 뷰·품질 속성·아키텍처 결정 기록(ADR)을 독립 영역으로 승격.
2. **KA 06. Software Engineering Operations *(v4.0 신설)***: CI/CD·배포·관찰 가능성(Observability)·인시던트 대응·SRE 운영 영역을 정식 편입.
3. **KA 13. Software Security *(v4.0 신설)***: 위협 모델링·시큐어 코딩·비밀 관리·공급망/서명 보안을 독립 영역으로 승격.

---

## 2. 18개 Knowledge Areas 전체 기준 및 `coralstay` 워크스페이스 매핑

| KA # | 공식 Knowledge Area 명칭 | 핵심 엔지니어링 질문 (기준잡기 관점) | `coralstay` 대응 저장소 / 도구 |
| :-: | :--- | :--- | :--- |
| **01** | **Software Requirements** | 요구사항이 모호함 없이 검증 가능하고 코드·테스트와 양방향 추적(RTM)되는가? | `dev-tools/requirements-engineering` (`req-lint`), `Backlog.md` |
| **02** | **Software Architecture** *(New v4.0)* | 아키텍처 분기와 트레이드오프가 `Why · How · Verify · Limit`과 ADR로 고정되어 있는가? | `coralstay-software-factory`, `media-orchestrator`, `github-gardenning` |
| **03** | **Software Design** | 모듈 경계·불변식·단방향 계층 의존성·인지 복잡도 상한이 코드 구조로 강제되는가? | `freeride/coding-style-refactoring-principles`, `freeride/doctree` |
| **04** | **Software Construction** | 구현 코드가 표준 언어 규약·린터·포매터·머리말 SSOT를 통과하고 재현 가능한가? | `freeride/handcrafted-{cpp,java,python,ts}`, `dev-tools/source-header`, `dev-tools/omnivim` |
| **05** | **Software Testing** | 단위·통합·E2E·커버리지 게이트가 자동 실행되어 회귀를 차단하는가? | `claude-code-agile-hooks`, `doctree` (`100%` 분기 커버리지), `requirements-engineering` |
| **06** | **Software Engineering Operations** *(New v4.0)* | 배포·관측·커널 수준 지연 실측·장애 최소 재현 환류 루프가 갖춰져 있는가? | `dev-tools/ebpf-wire-to-code-tracer` (`krayctl`), `troubleshooting`, `freeride/devOps-LifeCycle` |
| **07** | **Software Maintenance** | 변경 이력·의사결정·실패 기록(Dead-end)이 남아 후속 유지보수 비용을 낮추는가? | `dev-tools/central-docs-collector` (`central-docs`), `troubleshooting` |
| **08** | **Software Configuration Management** | 런타임·의존성·오픈소스 바이너리·심볼릭 링크·브랜치/워크트리가 결정론적으로 고정되는가? | `dev-tools/dev-toolchain`, `bin`, `coding-agent-git-commit-tool` |
| **09** | **Software Engineering Management** | 범위·일정·우선순위·리스크가 태스크 카드와 마일스톤으로 투명하게 통제되는가? | `Backlog.md`, `engineering-baselines` (PMBOK 8th 기준서) |
| **10** | **Software Engineering Process** | 계획 → 승인 → 구현 → 검증 → 병합 전이가 물리 훅과 상태 머신으로 강제되는가? | `claude-code-agile-hooks`, `agent-orchestrator` |
| **11** | **Software Engineering Models and Methods** | 요구사항(EARS/GORE)·도식(DOT/Mermaid)·IR(`content_data`)이 정형 모델로 표현되는가? | `requirements-engineering`, `freeride/doctree`, `coralstay-software-factory` |
| **12** | **Software Quality** | 정적 분석(`ruff`, `vulture`, `source-header lint`), 테스트 게이트, 리뷰 기준이 정량화되어 있는가? | `dev-tools/source-header`, `engineering-baselines` (`cli-audit`), `claude-code-agile-hooks` |
| **13** | **Software Security** *(New v4.0)* | 사람/AI SSH 서명 키 분리, 시크릿 차단, 공개 전 PII/키 정화, 타르 경로 이탈 방어가 작동하는가? | `upkeep`, `central-docs-collector` (Redaction), `doctree` (`audit` · safe tar) |
| **14** | **Software Engineering Professional Practice** | 저작권·라이선스(`AGPL-3.0-only`)·정직한 근거 표기(미검증 명시)·재현 가능성 윤리를 지키는가? | `freeride/references/` (원문 PDF 격리), `source-header` 4절 규칙 |
| **15** | **Software Engineering Economics** | 기능 추가 대비 유지보수·복잡도·토큰/실행 비용의 트레이드오프를 의사결정 전에 따지는가? | `Why · How · Verify · Limit` 의사결정 프레임워크 |
| **16** | **Computing Foundations** | OS·프로세스·메모리·파일시스템·네트워크·커널 동작 원리에 근거해 설계하는가? | `freeride/handcrafted-cpp`, `freeride/databases`, `ebpf-wire-to-code-tracer` |
| **17** | **Mathematical Foundations** | 논리·집합·그래프·선형대수·확률·통계·수치 오차(IEEE 754)를 검증 기준으로 활용하는가? | `freeride/math`, `freeride/handcrafted-python` |
| **18** | **Engineering Foundations** | 측정(Measurement)·실험 설계·근본 원인 분석(RCA)·통계적 검증에 기반해 판단하는가? | `ebpf-wire-to-code-tracer`, `troubleshooting`, `freeride/research` |

---

## 3. 기준 적용 원칙 (`RFC 2119` 수준 구분)

- **MUST**: 신규 저장소나 핵심 기능 설계 시 최소한 **KA 01(요구사항) · KA 02(아키텍처 결정) · KA 05(자동 테스트) · KA 08(버전/형상 고정) · KA 13(서명·시크릿 차단)** 5대 기준을 충족해야 합니다.
- **SHOULD**: CLI 실행 파일은 본 저장소의 [CLI 표준 규격서](../cli-standards/01-canonical-cli-standards.md) 및 `cli-audit` 기계 점검을 통과해야 합니다.
- **MAY**: 연구·실험 프로토타입 단계에서는 KA 06(운영 관측) 및 KA 15(경제성 분석)를 축소하되, `[한계]` 절에 미검증 범위를 명시합니다.
