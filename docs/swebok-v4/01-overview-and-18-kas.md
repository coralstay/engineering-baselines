---
title: swebok-v4-overview-and-18-kas
description: IEEE SWEBOK Guide V4.0a(August 2026, 411p) 원서 기반 18개 지식 영역(KA)·세부 토픽·Appendix B 국제표준 및 coralstay 워크스페이스 매핑
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# SWEBOK® Guide V4.0a (IEEE Computer Society) — 원서 기반 18개 지식 영역 기준서

> **근거 원서 (로컬 `raw/swebok-v4.pdf`, `.gitignore` 격리)**
> - **서명**: *Guide to the Software Engineering Body of Knowledge (SWEBOK® Guide) V4.0a*
> - **발행 / 편집**: IEEE Computer Society · Released **August 2026** · Editor **Hironori Washizaki** (Waseda University, IEEE Computer Society 2025 President)
> - **판권 / 서지**: Copyright © 2014–2025 IEEE · ISBN `978-0-7695-0000-3` · 총 `411쪽` · `SHA-256: 0c9db4da0b24...`
> - **공식 배포처**: [IEEE Computer Society — SWEBOK v4](https://www.computer.org/education/bodies-of-knowledge/software-engineering/v4) · [SWEBOK 메인](https://www.computer.org/education/bodies-of-knowledge/software-engineering)
> - **저작권 원칙**: 본 문서는 원서 PDF(`raw/swebok-v4.pdf`)를 Git에 복제하지 않고, 원서의 정확한 장·절 구조·페이지 색인·표준 목록을 근거로 `coralstay` 워크스페이스에 적용할 자체 공학 기준과 매핑을 정리한 문서입니다.

---

## 1. SWEBOK® Guide V4.0a의 원서 구조 및 V3 대비 핵심 변화 (`Introduction`, PDF p.38)

원서 `Introduction to the Guide`(p.38)에 명시된 V3(2014) ➔ V4.0a(2026)의 핵심 개정은 다음 세 축입니다.

1. **신규 3개 지식 영역(KA) 독립 신설 (15 KA ➔ 18 KA)**:
   - **Chapter 02. `Software Architecture` *(PDF p.67)***: 과거 Design 하위였던 아키텍처 뷰/뷰포인트·스타일·아키텍처 결정(ADR)·평가(`ATAM`/`SAAM`)를 독립 KA로 승격.
   - **Chapter 06. `Software Engineering Operations` *(PDF p.151)***: 설치·자동화·SRE·배포/롤백·인시던트/변경 통제·모니터링·텔레메트리를 정식 편입.
   - **Chapter 13. `Software Security` *(PDF p.264)***: SDLC 전 단계 시큐어 설계·취약점 관리·컨테이너/클라우드/IoT/ML 애플리케이션 보안을 독립 KA로 승격.
2. **Agile 및 DevOps의 전 KA 횡단 편입**: 단일 방법론 절에 가두지 않고 요구사항·아키텍처·구현·테스팅·운영·프로세스·품질·보안 KA 전반에 반복·점증적 실무와 DevOps를 통합.
3. **신흥 기술(AI · ML · IoT)의 기반 KA 및 응용 KA 편입**:
   - **Ch 05 §7** *(p.5-26)*: `Testing of and Testing Through Emerging Technologies`
   - **Ch 13 §6.3** *(p.13-6)*: `Security for Machine Learning-Based Application`
   - **Ch 16 §9** *(p.16-25~16-27, PDF p.337~339)*: `Artificial Intelligence and Machine Learning` — 특히 **§9.6 `AI and Software Engineering`** 은 소프트웨어 공학과 AI의 상호 관계를 **`AI for SE`**(요구사항 모호성 해소·결함 예측·테스트 생성·취약점 분석)와 **`SE for AI`**(AI 시스템 자체를 공학적으로 구축·검증) 두 갈래로 구분하며, **확률적·비결정적 거동(uncertain and stochastic behavior)** 과 구조화된 데이터 요건의 한계를 명시합니다.

---

## 2. 18개 Knowledge Areas 원서 장·절 구조 및 `coralstay` 매핑

아래 표의 장 번호·명칭·PDF 시작 페이지·핵심 1단계 토픽은 `raw/swebok-v4.pdf` 목차(PDF p.6~25) 및 본문 챕터 표지(PDF p.43~367)에서 직접 추출해 대조한 결과입니다.

| Ch | 공식 KA 명칭 (원서 원문) | PDF p. | 원서 핵심 1단계 토픽 (`Section 1..N`) | `coralstay` 대응 저장소 / CLI |
| :-: | :--- | :-: | :--- | :--- |
| **01** | **Software Requirements** | `p.43` | 1. Fundamentals · 2. Elicitation · 3. Analysis(Formal/Conflict) · 4. Specification(Structured NL/Acceptance/Model) · 5. Validation · 6. Management(Scrubbing/Change Control/Scope Matching) · 7. Practical(Prioritization/Tracing/Volatility) · 8. Tools | `dev-tools/requirements-engineering` (`req-lint`), `Backlog.md` |
| **02** | **Software Architecture** *(New V4)* | `p.67` | 1. Fundamentals(Senses/Stakeholders/Concerns) · 2. Description(Views & Viewpoints/Patterns & Styles/ADLs/Architecture as Significant Decisions) · 3. Process(Analysis/Synthesis/Evaluation/Tactics) · 4. Evaluation(Goodness/Reviews/Metrics) | `coralstay-software-factory`, `media-orchestrator`, `github-gardenning` |
| **03** | **Software Design** | `p.83` | 1. Fundamentals(Principles) · 2. Processes(High-Level/Detailed) · 3. Qualities(Concurrency/Persistence/Fault Tolerance/Variability) · 4. Recording(Structural/Behavioral/Patterns/Rationale) · 5. Strategies & Methods(OOD/CBD/DDD/Event-Driven) · 6. Quality Analysis & Evaluation | `freeride/coding-style-refactoring-principles`, `freeride/doctree` |
| **04** | **Software Construction** | `p.99` | 1. Fundamentals(Minimizing Complexity/Anticipating Change/Constructing for Verification/Reuse/Standards) · 2. Managing Construction · 3. Practical(Coding/Construction Testing/Integration) · 4. Technologies(API/DbC·Assertions/Error Handling/Concurrency/Test-First) · 5. Tools | `freeride/handcrafted-{cpp,java,python}`, `dev-tools/source-header`, `dev-tools/omnivim` |
| **05** | **Software Testing** | `p.117` | 1. Fundamentals(Faults vs. Failures) · 2. Test Levels · 3. Test Techniques(Spec/Structure/Experience/Fault & Mutation/Usage) · 4. Measures(SUT/Tests) · 5. Test Process · 6. Testing in Dev Processes & Domains · 7. Testing of/Through Emerging Technologies · 8. Tools | `claude-code-agile-hooks`, `doctree` (`100%` 분기 커버리지), `engineering-baselines` (`cli-audit`) |
| **06** | **Software Engineering Operations** *(New V4)* | `p.151` | 1. Fundamentals(Install/Scripting/Troubleshooting/Reliability) · 2. Planning(Environments/Availability·SLA/Capacity/DR·Failover/Controls) · 3. Delivery(Operational Verification/Release/Rollback & Migration/Problem Resolution) · 4. Control(Incident/Change/Monitor & Measure/Reporting) · 5. Practical(Prevention/Risk/Automation) · 6. Tools(Containers/Deploy/Telemetry) | `dev-tools/ebpf-wire-to-code-tracer` (`krayctl`), `troubleshooting`, `freeride/devOps-LifeCycle` |
| **07** | **Software Maintenance** | `p.167` | 1. Fundamentals(Evolution/Categories) · 2. Key Issues(Technical/Management/Costs/Measurement) · 3. Processes · 4. Techniques(Program Comprehension/Reengineering/Reverse Engineering/CI·CD·CT/Visualizing) · 5. Tools | `dev-tools/central-docs-collector` (`central-docs`), `troubleshooting` |
| **08** | **Software Configuration Management** | `p.185` | 1. Management of SCM Process(SCM Plan) · 2. Configuration Identification(CI/Baselines/Libraries) · 3. Change Control(Deviations & Waivers) · 4. Status Accounting · 5. Configuration Auditing(Functional/Physical/In-Process) · 6. Release Management & Delivery · 7. Tools | `dev-tools/dev-toolchain`, `bin`, `coding-agent-git-commit-tool` |
| **09** | **Software Engineering Management** | `p.202` | 1. Initiation & Scope Definition · 2. Software Project Planning(Deliverables/Estimation/Risk/Quality) · 3. Execution(Acquisition/Measurement/Monitor/Control) · 4. Review & Evaluation · 5. Closure · 6. SE Measurement · 7. Tools | `Backlog.md`, `engineering-baselines` (PMBOK 8th 연계) |
| **10** | **Software Engineering Process** | `p.221` | 1. Process Fundamentals · 2. Life Cycles(SLCP/Paradigms/Adaptation/Monitoring) · 3. Process Assessment & Improvement(GQM/Framework-Based/Agile) | `coralstay-software-factory`, `agent-orchestrator`, `claude-code-agile-hooks` |
| **11** | **Software Engineering Models and Methods** | `p.233` | 1. Modeling(Principles/Syntax·Semantics·Pragmatics/Pre·Postconditions·Invariants) · 2. Types of Models(Structural/Behavioral) · 3. Analysis of Models(Completeness/Consistency/Correctness/Traceability/Interaction) · 4. Methods(Heuristic/Formal/Prototyping/Agile) | `freeride/devOps-LifeCycle` (`TLA+` 66개 불변식), `requirements-engineering` (`P2`) |
| **12** | **Software Quality** | `p.246` | 1. Fundamentals(Culture & Ethics/Costs of Quality/Dependability & Integrity Levels) · 2. Quality Management Process(Improvement/Plan/Evaluate/CAPA) · 3. Software Quality Assurance Process(Process & Product Assurance/V&V & Testing) · 4. Tools | `source-header`, `req-lint`, `cli-audit`, `ruff`, `vulture` |
| **13** | **Software Security** *(New V4)* | `p.264` | 1. Fundamentals(Software/Info/Cyber Security) · 2. Management & Org(CMM/ISMS/Agile Security) · 3. Security Engineering & SDLC(Common Criteria) · 4. Security Engineering for Systems(Requirements/Design/Patterns/Construction/Testing/Vulnerability Mgmt) · 5. Tools · 6. Domain-Specific(Container & Cloud/IoT/ML-Based App) | `upkeep` (Secure Enclave 3신원 서명 분리), `doctree audit`, `gitleaks`, `trivy`, `checkov` |
| **14** | **Software Engineering Professional Practice** | `p.274` | 1. Professionalism(Ethics/Standards/Economic Impact/Legal/Documentation/Trade-Off Analysis) · 2. Group Dynamics & Psychology(Cognition/Problem Complexity/Uncertainty & Ambiguity) · 3. Communication Skills(Reading/Writing/Team/Presentation) | `source-header` (`[왜·동작·확인·한계]`), `central-docs`, `technical-decision-framework` |
| **15** | **Software Engineering Economics** | `p.288` | 1. Fundamentals(Cash Flow/Equivalence/Intangible Assets) · 2. Engineering Decision-Making Process · 3. For-Profit · 4. Nonprofit(Benefit-Cost/Cost-Effectiveness) · 5. Present Economy(Break-Even/Optimization) · 6. Multi-Attribute Decision-Making · 7. Intangible Assets · 8. Estimation · 9. Practical(Business Case/Systems Thinking) · 10. Related Concepts | `agent-orchestrator` (`$1` 상한), `react-next-spring-...` (`$30` Spot 비용 게이트) |
| **16** | **Computing Foundations** | `p.312` | 1. System Concepts · 2. Computer Architecture · 3. Data Structures & Algorithms · 4. Programming Languages · 5. Operating Systems · 6. Database Management · 7. Computer Networks · 8. Human Factors · 9. Artificial Intelligence & Machine Learning (`§9.6 AI and SE`) | `freeride/handcrafted-{cpp,java,python}`, `freeride/databases`, `ebpf-wire-to-code-tracer` |
| **17** | **Mathematical Foundations** | `p.345` | 1. Basic Logic · 2. Proof Techniques · 3. Set/Relation/Function · 4. Graph & Tree · 5. Finite-State Machine · 6. Grammar · 7. Number Theory · 8. Counting · 9. Discrete Probability · 10. Numerical Precision & Error · 11. Algebraic Structures · 12. Engineering Calculus · 13. New Advancements | `freeride/math`, `freeride/handcrafted-python` (`stats.py` 정확 통계 엔진) |
| **18** | **Engineering Foundations** | `p.367` | 1. Engineering Process · 2. Engineering Design · 3. Abstraction & Encapsulation · 4. Empirical Methods & Experimental Techniques(Designed/Observational/Retrospective) · 5. Statistical Analysis · 6. Modeling/Simulation/Prototyping · 7. Measurement(Scales/Reliability·Validity/GQM) · 8. Standards · 9. Root Cause Analysis(RCA) · 10. Industry 4.0 & SE | `troubleshooting` (RCA), `handcrafted-python` (대응표본 실험), `engineering-baselines` |

---

## 3. 부록(Appendices) 및 원서 Appendix B 핵심 국제 표준 (`PDF p.395~`)

원서 말미의 3개 부록 중 **Appendix B (`IEEE and ISO/IEC Standards Supporting the SWEBOK`, PDF p.395)** 는 18개 KA를 뒷받침하는 **170여 종의 IEEE · ISO/IEC 표준 지형도**를 제시합니다. `coralstay` 워크스페이스에서 직접 기준선으로 채택하는 핵심 표준군은 다음과 같습니다.

| 분류 (Appendix B 절) | 원서 등재 핵심 표준 식별자 | 워크스페이스 직접 연계 |
| :--- | :--- | :--- |
| **생명주기 기본 표준 (`B.3`)** | `ISO/IEC/IEEE 12207:2017` (소프트웨어 생명주기), `ISO/IEC/IEEE 15288:2023` (시스템 생명주기), `ISO/IEC/IEEE 24748-1..9` | [02-lifecycle-quality-gates.md](./02-lifecycle-quality-gates.md) |
| **요구사항 공학 (`B.4`)** | `ISO/IEC/IEEE 29148:2018` (요구공학) | `dev-tools/requirements-engineering` (`req-lint`) |
| **아키텍처 (`B.4`)** | `ISO/IEC/IEEE 42010:2022` (아키텍처 기술), `42020:2019` (아키텍처 프로세스), `42030` (아키텍처 평가) | `coralstay-software-factory` SDD · ADR |
| **테스팅 · V&V (`B.4~B.5`)** | `ISO/IEC/IEEE 29119-1..5` (소프트웨어 테스팅), `IEEE 1012-2016` (V&V), `IEEE 730-2014` (SQA) | `doctree` 100% 분기 커버리지 · `cli-audit` · `agile-hooks` |
| **DevOps · 운영 · 유지보수 (`B.4`)** | `ISO/IEC/IEEE 32675:2021` (DevOps), `ISO/IEC 20000-1:2018` (IT 서비스), `ISO/IEC/IEEE 14764:2021` (유지보수) | `devOps-LifeCycle` · `ebpf-wire-to-code-tracer` · `troubleshooting` |
| **형상 관리 · 측정 (`B.4~B.5`)** | `IEEE 828-2012` (SCM), `ISO/IEC/IEEE 15939:2017` (측정 프로세스), `ISO/IEC/IEEE 16085:2021` (리스크 관리) | `dev-toolchain` · `bin` · `coding-agent-git-commit-tool` |
| **품질 · 보안 · 윤리/AI (`B.4, B.6`)** | `ISO/IEC 25010:2023` (제품 품질 모델), `ISO/IEC 27001:2022` (ISMS), `ISO/IEC/IEEE 24748-7000:2022` / `IEEE Std 7000` (윤리적 시스템 설계) | `upkeep` 서명 분리 · `source-header` · `central-docs` PII 정화 |
| **어휘 기준 (`Introduction`)** | `ISO/IEC/IEEE 24765:2017` (`SEVOCAB` 공식 어휘집) | 전 저장소 용어 표류(Drift) 방지 기준 |
