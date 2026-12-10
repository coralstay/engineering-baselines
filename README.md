---
title: engineering-baselines
description: SWEBOK v4.0 · PMBOK 8th · CLI 표준 10선 엔지니어링 기준서 및 결정론적 CLI 계약 감사 도구(cli-audit)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# engineering-baselines

소프트웨어 공학 지식체계(**SWEBOK v4.0**), 프로젝트 관리 표준(**PMBOK Guide 8th Edition**), 그리고 사람·파이프·AI 에이전트가 함께 쓰는 **CLI 표준 10선**을 단일 Git 저장소로 체계화하고, 실제 CLI 도구의 블랙박스 계약을 기계적으로 감사하는 무의존성 Python CLI(**`cli-audit`**)를 제공하는 기준잡기(Engineering Baselines) 저장소입니다.

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 저장소와 자체 CLI 도구가 늘어나면서 *“공학 프로세스의 완료 기준은 무엇인가(SWEBOK)”, “범위·일정·리스크·가치 거버넌스는 어떻게 잡는가(PMBOK)”, “모든 CLI가 지켜야 할 최소 계약은 무엇인가(CLI 표준)”*가 개별 저장소마다 흩어지면 기준이 표류합니다. 이를 단일 기준 원장(Baseline SSOT)과 자동 감사 도구로 고정합니다. |
| **2. 어떻게 동작하는가 (`How`)** | ① **기준서 계층 (`docs/`, `templates/`)**: SWEBOK v4.0(18개 지식 영역 · 생명주기 품질 게이트), PMBOK 8th(6개 핵심 원칙 · 7개 성과 도메인 · `Backlog.md`/ADR 매핑 · 프로젝트 헌장 템플릿), CLI 표준 10선(POSIX·GNU·clig.dev·12-Factor·XDG·NO_COLOR·sysexits·RFC 2119·SemVer·Agent-Ergonomic CLI 규격)을 구조화합니다.<br>② **실행 검증 계층 (`cli-audit.py`)**: 시스템 Python 3.9 표준 라이브러리만으로 대상 CLI를 블랙박스 실행해 `--help`(`CLI-01`), `--version`(`CLI-02`), `NO_COLOR=1` ANSI 누출(`CLI-03`), 잘못된 인자 비-0 종료·Traceback 미노출(`CLI-04`), 실행 권한(`CLI-05`)을 결정론적으로 판정하고 사람용 표 또는 `--json` 리포트를 출력합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | • `/usr/bin/python3 -m py_compile cli-audit.py tests/test_cli_audit.py` (Python 3.9 호환)<br>• `/usr/bin/python3 -m unittest discover -s tests -v` (정상·위반 모의 CLI + `cli-audit` 자기 감사 전수 통과)<br>• `ruff check cli-audit.py tests/test_cli_audit.py` & `source-header lint --strict .`<br>• 전 공식 참조 URL 라이브 HTTP 검증(`BROKEN=0`) 및 실제 `~/githubs/bin/*` CLI 대상 `cli-audit` 실측 실행 |
| **4. 적용 경계 및 한계 (`Limit`)** | • **저작권 엄수**: IEEE SWEBOK v4.0 및 PMI PMBOK 8th의 저작권 보호 PDF/EPUB 원문은 절대 커밋하지 않으며(`.gitignore`로 `raw/`, `*.pdf`, `*.epub` 영구 격리), 공식 출처 링크와 독자 작성 기준·체크리스트·매핑만 수록합니다.<br>• **`cli-audit` 범위**: 부작용이 없는 안전한 블랙박스 호출(`--help`, `--version`, 미지원 플래그)만 수행합니다. 쓰기 서브커맨드의 멱등성·`--dry-run` 의미 검증은 각 도구의 단위/통합 테스트 책임입니다. |

---

## 2. 기준 체계 구조

```mermaid
flowchart LR
    subgraph Baselines["engineering-baselines (기준잡기 SSOT)"]
        SW["SWEBOK v4.0\n18 Knowledge Areas\n생명주기 품질 게이트"]
        PM["PMBOK 8th (2025)\n6 원칙 · 7 성과 도메인\nBacklog.md · ADR 매핑"]
        CLI["CLI 표준 10선\nPOSIX · GNU · clig.dev\nXDG · NO_COLOR · Agent 규격"]
    end

    subgraph Tooling["결정론적 검증 & 템플릿"]
        AUDIT["cli-audit.py\nCLI-01 ~ CLI-05 블랙박스 감사\n--json · --strict · NO_COLOR"]
        TPL["templates/\nPMBOK 8th 헌장\nCLI 계약 체크리스트"]
    end

    subgraph Workspace["coralstay 워크스페이스 적용"]
        RE["requirements-engineering\n(req-lint)"]
        DT["freeride / doctree\n(100% 커버리지)"]
        BIN["~/githubs/bin/*\n자체 CLI 도구군"]
    end

    SW --> RE
    SW --> DT
    PM --> TPL
    CLI --> AUDIT
    AUDIT --> BIN
```

---

## 3. 문서 구성 및 공식 출처

### 3.1 SWEBOK Version 4.0 (IEEE Computer Society)
- **공식 출처**: [SWEBOK Version 4.0](https://www.computer.org/education/bodies-of-knowledge/software-engineering/v4) · [SWEBOK 메인](https://www.computer.org/education/bodies-of-knowledge/software-engineering)
- [docs/swebok-v4/01-overview-and-18-kas.md](docs/swebok-v4/01-overview-and-18-kas.md) — v4.0 신설 3개 KA(`Software Architecture`, `Software Engineering Operations`, `Software Security`) 포함 18개 지식 영역 전체 요약 및 `coralstay` 저장소 매핑
- [docs/swebok-v4/02-lifecycle-quality-gates.md](docs/swebok-v4/02-lifecycle-quality-gates.md) — 요구사항 ➔ 아키텍처 ➔ 구현 ➔ 검증 ➔ 운영 생명주기 품질 게이트 기준

### 3.2 PMBOK Guide 8th Edition (`ANSI/PMI 99-001-2025`, ISBN `9781628258295`)
- **공식 출처**: [PMI — PMBOK Guide](https://www.pmi.org/standards/pmbok)
- [docs/pmbok-8th/01-principles-and-domains.md](docs/pmbok-8th/01-principles-and-domains.md) — 6개 핵심 원칙, 7개 성과 도메인(`Governance`, `Scope`, `Schedule`, `Finance`, `Stakeholders`, `Resources`, `Risk`), 5개 포커스 영역 / 40개 비규범 프로세스 구조
- [docs/pmbok-8th/02-backlog-and-adr-mapping.md](docs/pmbok-8th/02-backlog-and-adr-mapping.md) — `Backlog.md` 태스크 카드·ADR·`Why/How/Verify/Limit` 프레임워크와의 1:1 매핑
- [templates/project-charter-pmbok8-template.md](templates/project-charter-pmbok8-template.md) — PMBOK 8th 기반 프로젝트 헌장(Charter) 템플릿

### 3.3 CLI 표준 10선 & Agent-Ergonomic CLI 규격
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
- [docs/cli-standards/01-canonical-cli-standards.md](docs/cli-standards/01-canonical-cli-standards.md) — CLI 표준·가이드라인 10선 비교 및 `MUST`/`SHOULD` 계약 정리
- [docs/cli-standards/02-agent-ergonomic-cli-spec.md](docs/cli-standards/02-agent-ergonomic-cli-spec.md) — AI 코딩 에이전트 친화 CLI 규격 (`AE-01` ~ `AE-08`)
- [templates/cli-contract-checklist-template.md](templates/cli-contract-checklist-template.md) — 신규 CLI 배포 전 점검 체크리스트

---

## 4. `cli-audit` 사용법

`cli-audit`은 외부 패키지 없이 시스템 Python 3.9 표준 라이브러리로 실행됩니다(`~/githubs/bin/cli-audit` 심볼릭 링크 제공).

```bash
# 단일 CLI 감사 (기본 모드: MUST 실패 시 exit 1, SHOULD 경고는 통과)
cli-audit req-lint

# 여러 CLI 동시 감사 + 엄격 모드(WARN도 실패 처리)
cli-audit cli-audit req-lint doctree source-header --strict

# 에이전트/CI 파이프라인용 JSON 출력
cli-audit cli-audit req-lint --json

# 타임아웃 지정 (기본 5.0초)
cli-audit ./cli-audit.py --timeout 3
```

### 감사 규칙 요약

| 규칙 ID | 수준 | 검사 내용 |
| :--- | :-: | :--- |
| **`CLI-01`** | `MUST` | `--help` 호출 시 종료 코드 `0`과 비어 있지 않은 `stdout` 출력 |
| **`CLI-02`** | `SHOULD` | `--version` 호출 시 종료 코드 `0`과 비어 있지 않은 버전 출력 |
| **`CLI-03`** | `MUST` | `NO_COLOR=1` 환경에서 `stdout`·`stderr` 모두 ANSI 이스케이프(`\x1b[`) `0`건 |
| **`CLI-04`** | `MUST` | 알 수 없는 플래그(`--__cli_audit_invalid_flag__`) 전달 시 비-0 종료 코드 반환 및 미처리 Python `Traceback` 미노출 |
| **`CLI-05`** | `MUST` | 대상 명령이 `PATH` 또는 파일 경로로 해석되며 실행 권한(`X_OK`) 보유 |

---

## 5. 로컬 원문 보관 규칙 (`raw/` 격리)

공식 PDF/EPUB 원문을 로컬 참고용으로 둘 때는 반드시 `.gitignore`로 격리된 `raw/` 디렉토리 아래에만 저장합니다. `raw/`, `*.pdf`, `*.epub` 파일은 Git에 절대 커밋하지 않습니다.

```text
engineering-baselines/
├── README.md
├── LICENSE
├── .gitignore                   # raw/, *.pdf, *.epub 영구 제외
├── .source-header.json
├── cli-audit.py                 # CLI 계약 자동 감사 도구 (Python 3.9 stdlib)
├── docs/
│   ├── swebok-v4/
│   ├── pmbok-8th/
│   └── cli-standards/
├── templates/
│   ├── project-charter-pmbok8-template.md
│   └── cli-contract-checklist-template.md
└── tests/
    └── test_cli_audit.py
```

---

## 6. 검증 및 테스트

```bash
# Python 3.9 문법 검사
/usr/bin/python3 -m py_compile cli-audit.py tests/test_cli_audit.py

# 단위·통합 테스트
/usr/bin/python3 -m unittest discover -s tests -v

# 린트 & 헤더 규약 검사
ruff check cli-audit.py tests/test_cli_audit.py
source-header lint --strict .
```
