---
title: swebok-v4-lifecycle-quality-gates
description: SWEBOK Guide V4.0a(August 2026) 원서 챕터별 토픽과 Appendix B 국제 표준에 직접 근거한 단계별 생명주기 품질 게이트 기준
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# SWEBOK® Guide V4.0a 원서 기반 — 생명주기 품질 게이트

> **근거 원서**: `raw/swebok-v4.pdf` (*SWEBOK® Guide V4.0a*, August 2026, 411쪽) — Chapters 01~13, Chapter 16 §9.6, Chapter 18 §4·§7·§9 및 Appendix B(`ISO/IEC/IEEE 12207:2017` 계열 표준)
> **원칙**: SWEBOK V4.0a `Ch 16 §9.6`(p.16-27)은 AI/LLM을 소프트웨어 공학(`AI for SE`)에 투입할 때 **확률적·비결정적 거동(uncertain and stochastic behavior)** 의 한계를 명시합니다. 따라서 모든 생명주기 단계의 통과/차단 판정은 가능한 한 **무-LLM 결정론적 게이트**로 물리 고정합니다.

---

## 1. 생명주기 6단계 품질 게이트 매트릭스 (원서 챕터·절 근거)

| 단계 | SWEBOK V4.0a 원서 근거 (`Ch · §`) | 대응 Appendix B 표준 | 필수 통과 조건 (결정론적 게이트) | 실행 도구 / 산출물 |
| :--- | :--- | :--- | :--- | :--- |
| **G1. 요구사항 명세 & 검증** | **Ch 01** `§1.2~1.7`(분류), `§3.3`(형식 분석), `§4.2~4.3`(구조화 자연어·인수 기준), `§5`(검증), `§7.3`(추적성) | `ISO/IEC/IEEE 29148:2018` | 모호어 0건, RFC 2119 규범 동사 충족, 정량 NFR 지표 명시, `Goal ↔ REQ ↔ Test` 양방향 추적성 누락 0건 | `req-lint check <srs.md> --require-trace <rtm.md> --strict` (`exit 0`) |
| **G2. 아키텍처 & 설계 결정** | **Ch 02** `§2.1`(뷰/뷰포인트), `§2.4`(중요 결정으로서의 아키텍처), `§4.3`(아키텍처 리뷰)<br>**Ch 03** `§1.4`(설계 원칙), `§4.6`(설계 근거)<br>**Ch 11** `§1.4`(사전/사후조건·불변식) | `ISO/IEC/IEEE 42010:2022`, `42020:2019`, `42030` | 모든 기술 선택·구조 분기를 `Why · How · Verify · Limit` 4단으로 명시하고 ADR 또는 `Backlog.md` 계획 승인(Touch ID) 확보 | `Backlog.md` 태스크 카드, ADR, `TLA+` 불변식 모델(`devOps-LifeCycle`) |
| **G3. 구현 & 정적 품질** | **Ch 04** `§1.1`(복잡도 최소화), `§1.3`(검증을 위한 구현), `§1.5`(표준 적용), `§4.4`(단언·계약에 의한 설계), `§4.16`(Test-First)<br>**Ch 12** `§3.3`(제품 보증) | `ISO/IEC 25010:2023`, `IEEE 730-2014` | 대상 런타임 문법 검사(`py_compile` Python 3.9 등), 린터(`ruff`/`shellcheck`), 불필요 코드(`vulture`), 4절 머리말(`[왜·동작·확인·한계]`) 0건 위반 | `source-header lint --strict`, `ruff`, `vulture`, `omnivim check` |
| **G4. 테스트 & 계약 검증** | **Ch 05** `§1.1`(Fault vs. Failure), `§2`(테스트 레벨), `§3.1~3.4`(명세·구조·변이 기법), `§4`(측정치)<br>**Ch 12** `§3.4`(V&V & Testing) | `ISO/IEC/IEEE 29119-1..5`, `IEEE 1012-2016` | 단위·통합 테스트 100% 통과, 가짜 통과(공허한 단언) 반증, CLI 도구 배포 시 `CLI-01~CLI-05` 블랙박스 감사 통과 | `unittest`/`pytest`, `cli-audit <cmd> --strict`, `doctree audit --self-check` |
| **G5. 형상·보안·릴리스 통제** | **Ch 08** `§2.3`(베이스라인 식별), `§3`(변경 통제), `§5`(기능·물리 형상 감사)<br>**Ch 13** `§3.1`(SDLC 보안), `§4.6`(취약점 관리), `§6.1`(컨테이너/클라우드) | `IEEE 828-2012`, `ISO/IEC 27001:2022`, `ISO/IEC 15408-1:2022` | 런타임·심링크 드리프트 0건, 저작권 원본(`raw/`·`*.pdf`) 미추적 격리, 시크릿 유출 0건, 신원 분리 SSH 서명(`sig=G`) | `dev-toolchain workspace status`, `gitleaks`, `trivy`, `checkov`, `upkeep` SSH 서명 |
| **G6. 운영 관측 & 근본 원인 환류** | **Ch 06** `§3.2~3.3`(릴리스·롤백), `§4.1`(인시던트), `§4.3`(모니터링·측정)<br>**Ch 07** `§4.4`(CI/CD/CT)<br>**Ch 18** `§4`(실증 실험), `§7.6`(GQM), `§9`(RCA) | `ISO/IEC/IEEE 32675:2021`, `ISO/IEC/IEEE 14764:2021`, `ISO/IEC/IEEE 15939:2017` | 실측 텔레메트리(`[VERDICT]`) 기반 병목 판정, 장애 발생 시 최소 재현 코드로 붕괴 조건 증명 후 후속 백로그 태스크 환류 | `krayctl` (eBPF), `troubleshooting` RCA 재현 코드, `central-docs` 수동 스냅샷 |

---

## 2. 원서 기반 핵심 공학 불변식 4원칙

1. **결함(Fault)과 실패(Failure)의 엄격한 분리 (`Ch 05 §1.1`, `Ch 18 §9`)**:
   - 로그 증상(Failure)만 덮지 않고, 원천 코드·커널·바이트 스트림 수준에서 결함(Fault)을 100% 재현한 뒤 수정합니다.
2. **측정 없는 개선 금지 — GQM 패러다임 (`Ch 10 §3.2`, `Ch 18 §7.6`)**:
   - 모든 품질·성능 개선은 **목표(Goal) ➔ 질문(Question) ➔ 실측 지표(Metric)** 연결 없이 “더 좋아졌다”고 선언하지 않습니다.
3. **형상 감사와 베이스라인 불변성 (`Ch 08 §2.3 & §5.1~5.2`)**:
   - 기능 형상 감사(요구 기능 충족 여부: 테스트·린트)와 물리 형상 감사(선언된 파일·링크·버전과 실제 산출물 일치 여부: `dev-toolchain workspace status`, `doctree audit --tree`)를 모두 통과해야 베이스라인으로 승격합니다.
4. **AI/ML 적용 경계의 공학적 통제 (`Ch 13 §6.3`, `Ch 16 §9.6`)**:
   - `AI for SE`(초안 생성·탐색·요약)는 확률적 출력이므로 반드시 `G1~G5`의 결정론적 게이트를 통과해야 하며, 게이트 판정 로직 자체에 비결정적 LLM을 대체 투입하지 않습니다.
