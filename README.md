---
title: engineering-baselines
description: SWEBOK Guide V4.0a(411p) · PMBOK Guide 8th Edition(335p) 원서 기반 공학 문서 및 CLI 표준 10선 · 결정론적 CLI 계약 감사기(cli-audit)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# engineering-baselines

실제 보유 원서 두 권(**`SWEBOK® Guide V4.0a`**, 411쪽 · **`PMBOK® Guide 8th Edition`**, 335쪽)의 1차 목차·장절·표·프로세스를 직접 추출·대조해 정리한 소프트웨어 공학·프로젝트 관리 문서와, 사람·파이프·AI 에이전트가 함께 쓰는 **CLI 표준 10선** 및 블랙박스 CLI 계약 감사 도구(**`cli-audit`**)를 함께 관리하는 엔지니어링 기준잡기 저장소입니다.

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 다수 저장소와 자체 CLI(`~/githubs/bin/*`)를 운영할 때 *"소프트웨어 공학 완료 기준은 무엇인가(SWEBOK)"*, *"범위·일정·리스크·AI 거버넌스는 어떻게 통제하는가(PMBOK)"*, *"모든 CLI가 지켜야 할 최소 인터페이스는 무엇인가(CLI 표준)"*를 기억이나 관성에 맡기면 기준이 표류합니다. 실제 보유 원서 2권(`raw/swebok-v4.pdf`, `raw/PMBOK-8th.pdf`)과 국제 CLI 표준을 단일 기준 원장과 자동 감사기로 고정합니다. |
| **2. 어떻게 동작하는가 (`How`)** | ① **원서 기반 공학 문서 (`docs/swebok-v4/`, `docs/pmbok-8th/`, `templates/`)**: 로컬 `raw/`에 배치한 두 원서 PDF에서 `pdftotext` 및 `doctree ocr`(Apple Vision)로 실제 판권지·18개 KA 장절·Appendix B 국제표준·`Table 2-1`(40개 프로세스 매트릭스)·`Table 4-1`(헌장 12요소/범위 4요소)·`Figure 4-5`(RBS)·`Appendix X3`(AI 3단계)를 직접 추출·대조해 문서화합니다.<br>② **CLI 표준 10선 & 실행 검증 (`docs/cli-standards/`, `cli-audit.py`)**: POSIX·GNU·`clig.dev`·`12-Factor`·`XDG`·`NO_COLOR`·`sysexits`·`RFC 2119`·`SemVer`·Agent-Ergonomic 규격을 정리하고, Python 3.9 표준 라이브러리 기반 `cli-audit.py`가 대상 CLI를 블랙박스 실행해 `CLI-01 ~ CLI-05`를 판정합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | • 두 원서 로컬 파일 SHA-256 검증(`swebok-v4.pdf`: `0c9db4da0b24...`, `PMBOK-8th.pdf`: `11aeba538850...` — Google Drive `drive:072` 동일 원본) 및 `.gitignore` 격리 확인<br>• `/usr/bin/python3 -m py_compile cli-audit.py tests/test_cli_audit.py` & `/usr/bin/python3 -m unittest discover -s tests -v` (`11/11` 통과)<br>• `ruff check` & `source-header lint --strict .` `0건` 위반<br>• 공식 참조 URL `17/17` 라이브 HTTP 검증(`BROKEN=0`) 및 실전 워크스페이스 CLI 감사(`cli-audit`, `req-lint`, `doctree`, `source-header`) |
| **4. 적용 경계 및 한계 (`Limit`)** | • **저작권 엄수**: IEEE SWEBOK V4.0a 및 PMI PMBOK 8th 원본 PDF는 로컬 `dev-tools/engineering-baselines/raw/`에만 배치하며, `.gitignore`로 `raw/`, `*.pdf`, `*.epub`을 영구 제외해 공개 GitHub로 절대 업로드하지 않습니다. 공개 문서는 원서 본문 복제 없이 정확한 구조·표·프로세스·페이지 색인에 근거한 독자 정리본입니다.<br>• **`cli-audit` 범위**: 부작용 없는 읽기 전용 플래그(`--help`, `--version`, 미지원 플래그)만 검사합니다. 쓰기 서브커맨드의 `--dry-run`·멱등성은 각 도구 자체 테스트로 검증합니다. |

---

## 2. 로컬 원서 파일 배치 (`raw/` — `.gitignore` 영구 격리)

로컬 작업 환경에서는 아래 두 원서 PDF를 `dev-tools/engineering-baselines/raw/` 아래에 두고 문서 대조·갱신의 1차 근거로 사용합니다.

| 로컬 파일 경로 (`git` 미추적) | 원서 판본 · 발행 정보 | 크기 · 쪽수 | `SHA-256` 앞 12자리 | 확보 출처 |
| :--- | :--- | :---: | :---: | :--- |
| `raw/swebok-v4.pdf` | **SWEBOK® Guide V4.0a** *(Released Aug 2026 · Ed. Hironori Washizaki · ISBN `978-0-7695-0000-3`)* | `5.7 MB` · `411p` | `0c9db4da0b24` | 로컬 배치 완료 (`~/Downloads` 원본 정리 완료 · 텍스트 레이어 내장) |
| `raw/PMBOK-8th.pdf` | **PMBOK® Guide 8th Edition** *(`ANSI/PMI 99-001-2025` · ©2025 PMI · ISBN `978-1-62825-829-5` / `830-1`)* | `114 MB` · `335p` | `11aeba538850` | Google Drive `drive:072` (`freeride/learning` 동기화본 · Apple Vision OCR 대조) |

---

## 3. 기준 체계 구조

```mermaid
flowchart LR
    subgraph RawBooks["로컬 원서 (raw/ — .gitignore 격리)"]
        PDF1["raw/swebok-v4.pdf\nSWEBOK V4.0a (411p)\n18 KA · Appendix B"]
        PDF2["raw/PMBOK-8th.pdf\nPMBOK 8th (335p)\n6 원칙 · 7 도메인 · 40 프로세스 · X3 AI"]
    end

    subgraph Baselines["engineering-baselines (Git 공개 원장)"]
        SW["docs/swebok-v4/\n18 KA 원서 목차·표준 매핑\n6단계 생명주기 품질 게이트"]
        PM["docs/pmbok-8th/\nTable 2-1 (40 프로세스)\nBacklog·ADR·X3 AI 매핑"]
        CLI["docs/cli-standards/\nCLI 표준 10선\nAgent-Ergonomic CLI 규격"]
    end

    subgraph Tooling["결정론적 검증 & 템플릿"]
        AUDIT["cli-audit.py\nCLI-01 ~ CLI-05 블랙박스 감사\n--json · --strict · NO_COLOR"]
        TPL["templates/\nPMBOK 8th Table 4-1 헌장\nCLI 계약 체크리스트"]
    end

    PDF1 --> SW
    PDF2 --> PM
    PM --> TPL
    CLI --> AUDIT
```

---

## 4. 문서 구성 및 공식 출처

### 4.1 SWEBOK® Guide V4.0a (IEEE Computer Society · `raw/swebok-v4.pdf`)
- **공식 배포처**: [SWEBOK Version 4](https://www.computer.org/education/bodies-of-knowledge/software-engineering/v4) · [SWEBOK 메인](https://www.computer.org/education/bodies-of-knowledge/software-engineering)
- [docs/swebok-v4/01-overview-and-18-kas.md](docs/swebok-v4/01-overview-and-18-kas.md) — `SWEBOK® Guide V4.0a`(Aug 2026) 18개 챕터 정확한 PDF 페이지(`p.43~367`)·1단계 토픽·Appendix B 170+ 국제 표준·`Ch 16 §9.6 AI for SE vs SE for AI` 정리
- [docs/swebok-v4/02-lifecycle-quality-gates.md](docs/swebok-v4/02-lifecycle-quality-gates.md) — 원서 Ch 01~13 · Ch 18 · Appendix B(`ISO/IEC/IEEE 12207:2017` 계열) 기반 6단계 결정론적 생명주기 품질 게이트

### 4.2 PMBOK® Guide 8th Edition (`ANSI/PMI 99-001-2025` · `raw/PMBOK-8th.pdf`)
- **공식 안내처**: [PMI — PMBOK® Guide](https://www.pmi.org/standards/pmbok)
- [docs/pmbok-8th/01-principles-and-domains.md](docs/pmbok-8th/01-principles-and-domains.md) — Part 1 6대 원칙·5대 Focus Areas, Part 2 **`Table 2-1` 7개 도메인 × 40개 프로세스 전체 정본 매트릭스**, 4단계 테일러링, **`Appendix X3` AI 3단계(`Automation` · `Assistance` · `Augmentation`) & 책임 5원칙**
- [docs/pmbok-8th/02-backlog-and-adr-mapping.md](docs/pmbok-8th/02-backlog-and-adr-mapping.md) — Focus Areas · 7개 성과 도메인 · `Appendix X3` AI 경계와 `Backlog.md` / ADR / Agent OS 1:1 매핑
- [templates/project-charter-pmbok8-template.md](templates/project-charter-pmbok8-template.md) — 원서 **`Table 4-1`(p.181)** Project Charter 12요소 · Project Scope Statement 4요소 및 **`Figure 4-5`(p.186)** RBS 4분류 기반 헌장 템플릿

### 4.3 CLI 표준 10선 & Agent-Ergonomic CLI 규격
- **공식 출처**:
  [POSIX.1-2024 §12.2](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html) ·
  [GNU CLI Standards](https://www.gnu.org/prep/standards/html_node/Command_002dLine-Interfaces.html) ·
  [clig.dev](https://clig.dev/) ·
  [12-Factor CLI Apps](https://medium.com/@jdxcode/12-factor-cli-apps-dd3c227a0e46) ([12factor.net](https://12factor.net/)) ·
  [XDG Base Directory](https://specifications.freedesktop.org/basedir/latest/) ·
  [NO_COLOR](https://no-color.org/) ·
  [FORCE_COLOR](https://force-color.org/) ·
  [FreeBSD sysexits(3)](https://man.freebsd.org/cgi/man.cgi?query=sysexits) ·
  [RFC 2119](https://www.rfc-editor.org/info/rfc2119/) / [RFC 8174](https://www.rfc-editor.org/info/rfc8174/) ·
  [SemVer 2.0.0](https://semver.org/) ·
  [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) ·
  [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/)
- [docs/cli-standards/01-canonical-cli-standards.md](docs/cli-standards/01-canonical-cli-standards.md) — CLI 표준·가이드라인 10선 비교 및 `MUST`/`SHOULD` 계약
- [docs/cli-standards/02-agent-ergonomic-cli-spec.md](docs/cli-standards/02-agent-ergonomic-cli-spec.md) — AI 코딩 에이전트 친화 CLI 규격 (`AE-01` ~ `AE-08`)
- [templates/cli-contract-checklist-template.md](templates/cli-contract-checklist-template.md) — 신규 CLI 배포 전 계약 점검 체크리스트

---

## 5. `cli-audit` 사용법

`cli-audit`은 외부 패키지 없이 시스템 Python 3.9 표준 라이브러리로 실행됩니다(`~/githubs/bin/cli-audit` 심볼릭 링크 제공).

```bash
# 단일 CLI 감사 (MUST 실패 시 exit 1, SHOULD 경고는 통과)
cli-audit req-lint

# 여러 CLI 동시 감사 + 엄격 모드(WARN도 실패 처리)
cli-audit cli-audit req-lint doctree source-header --strict

# 에이전트/CI 파이프라인용 JSON 출력
cli-audit cli-audit req-lint --json
```

| 규칙 ID | 수준 | 검사 내용 |
| :--- | :-: | :--- |
| **`CLI-01`** | `MUST` | `--help` 호출 시 종료 코드 `0`과 비어 있지 않은 `stdout` 출력 |
| **`CLI-02`** | `SHOULD` | `--version` 호출 시 종료 코드 `0`과 비어 있지 않은 버전 출력 |
| **`CLI-03`** | `MUST` | `NO_COLOR=1` 환경에서 `stdout`·`stderr` 모두 ANSI 이스케이프(`\x1b[`) `0`건 |
| **`CLI-04`** | `MUST` | 알 수 없는 플래그(`--__cli_audit_invalid_flag__`) 전달 시 비-0 종료 코드 반환 및 미처리 Python `Traceback` 미노출 |
| **`CLI-05`** | `MUST` | 대상 명령이 `PATH` 또는 파일 경로로 해석되며 실행 권한(`X_OK`) 보유 |

---

## 6. 검증 및 테스트

```bash
/usr/bin/python3 -m py_compile cli-audit.py tests/test_cli_audit.py
/usr/bin/python3 -m unittest discover -s tests -v
ruff check cli-audit.py tests/test_cli_audit.py
source-header lint --strict .
```

---

## 7. 앞으로 할 일 (Roadmap — 3대 엔지니어링 기준서 심화)

아래 3개 축을 순서대로 원서·국제 표준에 근거해 정밀 문서화하고 워크스페이스 검증 게이트와 연결합니다.

- [ ] **1. `SWEBOK® Guide V4.0a` 원서 기반 심화 문서화** (`raw/swebok-v4.pdf`, 411쪽)
  - 18개 Knowledge Areas 중 핵심 장(Ch 01 Requirements · Ch 02 Architecture · Ch 04 Construction · Ch 05 Testing · Ch 06 Operations · Ch 08 SCM · Ch 12 Quality · Ch 13 Security · Ch 16 §9.6 AI for SE / SE for AI) 원서 정독 후 장별 실전 기준서·체크리스트 작성
  - Appendix B 주요 국제 표준(`ISO/IEC/IEEE 12207:2017`, `29148:2018`, `42010:2022`, `25010:2023`, `32675:2021`)과의 추적 매핑 정교화
- [ ] **2. `PMBOK® Guide 8th Edition` 원서 기반 심화 문서화** (`raw/PMBOK-8th.pdf`, 335쪽)
  - Part 1(가치 전달 시스템 · 6대 원칙 · 5대 Focus Areas) 및 Part 2(7개 성과 도메인 × 40개 프로세스 · 4단계 테일러링 · `Table 4-1` · `Figure 4-5` RBS · `Appendix X3` AI 3단계) 전수 정독 후 `Backlog.md` / ADR / Agent OS 운영 기준서 고도화
- [ ] **3. `Software Testing` 국제 표준 기준 수립** *(표준 조합 확정 후 `docs/testing-standards/` 신설)*
  - **국제 공식 표준**: [`ISO/IEC/IEEE 29119`](https://softwaretestingstandard.org/) 시리즈(`29119-1:2022` 개념 · `29119-2:2021` 프로세스 · `29119-3:2021` 문서 · `29119-4:2021` 기법 · `29119-5:2024` 키워드 기반 · `TR 29119-11:2020` AI 시스템 테스팅)
  - **무료 공개 실무 실러버스 (원문 PDF 즉시 확보 가능)**: [`ISTQB® CTFL v4.0`](https://istqb.org/certifications/certified-tester-foundation-level-ctfl-v4-0/) + [`ISTQB® CT-AI v2.0`](https://istqb.org/certifications/certified-tester-ai-testing-ct-ai/)
  - **V&V · 보안 검증 보완 표준**: [`IEEE Std 1012-2024`](https://standards.ieee.org/ieee/1012/7324/) (무결성 등급별 V&V) · [`OWASP ASVS v5.0`](https://asvs.dev/) (보안 검증) · `SWEBOK V4.0a Ch 05` (변이·속성 기반 테스팅) + `freeride` 보유 테스트 서적 5권(*단위 테스트*, *TDD*, *JUnit in Action 3판*, *실용주의 단위 테스트*, *Apache JMeter*)

