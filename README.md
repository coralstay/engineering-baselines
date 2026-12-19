---
title: engineering-baselines
description: CLI 표준 10선 · Agent-Ergonomic CLI 규격 및 무의존성 품질 게이트 도구(cli-audit · mut-audit · arch-fitness)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-19'
---

# engineering-baselines

사람·파이프·CI·AI 코딩 에이전트가 함께 쓰는 **CLI 표준 10선**과 **Agent-Ergonomic CLI 규격**을 정리하고, 실제 CLI 실행 파일의 블랙박스 계약을 기계적으로 감사하는 **`cli-audit`** 및 무의존성 품질 게이트 CLI(**`mut-audit.py`**, **`arch-fitness.py`**)를 관리하는 저장소입니다.

> **3대 공학 표준 원서 저장소 분리 안내**
> - **`SWEBOK® Guide V4.0a` · `PMBOK® Guide 8th Edition` · `Software Testing` 국제 표준(`ISO 29119` · `ISTQB CTFL v4.0.1 / CT-AI v2.0` · `IEEE 1012-2024` · `OWASP ASVS v5.0.0`)** 원서와 기준서는 전용 저장소 **[`coralstay/engineering-standards`](https://github.com/coralstay/engineering-standards)** 로 분리 관리합니다.
> - 요구사항 공학 표준(`ISO/IEC/IEEE 29148` · `EARS` · `RTM`)과 `req-lint`는 **[`coralstay/requirements-engineering`](https://github.com/coralstay/requirements-engineering)** 에서 관리합니다.

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 워크스페이스(`~/githubs/bin/*`, 58종)에 자체 CLI 도구가 늘어나면서 `--help`, `--version`, `NO_COLOR`, 비-TTY 안전성, 오류 종료 코드, `--json` 출력 같은 기본 인터페이스 계약과 코드 품질(변이 점수·아키텍처 결합도·Py3.9 호환성)이 도구마다 어긋나는 드리프트가 발생합니다. 업계 표준 10선과 자동 블랙박스/정적/변이 품질 게이트로 품질 바닥선을 고정합니다. |
| **2. 어떻게 동작하는가 (`How`)** | ① **CLI 표준 규격서 (`docs/cli-standards/`, `templates/`)**: POSIX.1-2024 §12.2 · GNU CLI · `clig.dev` · 12-Factor CLI · XDG · `NO_COLOR`/`FORCE_COLOR` · BSD `sysexits(3)` · RFC 2119/8174 · SemVer/Conventional Commits · Agent-Ergonomic CLI 규격(`AE-01~AE-08`)과 배포 전 체크리스트를 정의합니다.<br>② **블랙박스 CLI 감사기 (`cli-audit.py` + `cli_audit/` 7모듈)**: 시스템 Python 3.9+ 표준 라이브러리만으로 대상 CLI를 비대화형(`stdin=DEVNULL`, PTY/PIPE 선택) 실행해 `CLI-01 ~ CLI-09`를 판정하고 사람용 표 또는 RFC 8259 `--json` 리포트를 출력합니다(`~/githubs/bin/cli-audit` 심볼릭 링크 제공).<br>③ **저장소 로컬 품질 게이트 (`mut-audit.py`, `arch-fitness.py`, `quality_gates/` 4모듈)**: 외부 의존성 없이 AST Mutation Testing(TCE · 커버리지 가지치기 · Shadow/MetaPath 격리)과 Neal Ford Architectural Fitness Functions(`FF-01 ~ FF-08` · Tarjan SCC · 래칫 베이스라인)를 실행합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | • `/usr/bin/python3 -B -m unittest discover -s tests -v` (Python 3.9.6 호환 전수 통과)<br>• `python3 -B -m unittest discover -s tests -v` 및 `pytest -p no:cacheprovider` (단위 + Hypothesis PBT + 고급 품질 게이트 7종 전수 통과)<br>• `./arch-fitness.py --strict cli-audit.py mut-audit.py arch-fitness.py cli_audit quality_gates` (0건)<br>• `ruff check .`, `source-header lint --strict .` (`0건`) 및 `./cli-audit.py --strict ./cli-audit.py ./mut-audit.py ./arch-fitness.py` 자기 감사 통과 |
| **4. 적용 경계 및 한계 (`Limit`)** | • `cli-audit`은 부작용 없는 읽기 전용 프로브(`--help`, `--version`, 미지원 플래그)만 호출합니다. 쓰기 서브커맨드의 `--dry-run`·멱등성·도메인 출력 정확성은 각 도구 자체 테스트 책임입니다.<br>• `mut-audit.py`와 `arch-fitness.py`는 저장소 로컬 진입점으로 제공되며(`~/githubs/bin/` 전역 심볼릭 링크는 별도 `bin`/`dev-toolchain` 등록 대상), 정적 AST 범위 밖의 동적 임포트나 비결정적 I/O 테스트는 각 도구별 격리 픽스처가 필요합니다. |

---

## 시스템 아키텍처 및 저장소 구조

```mermaid
flowchart LR
    Cat["catalog/bin-cli-catalog.json<br/>단일 정본 명령줄 카탈로그"] --> Audit["cli-audit.py<br/>CLI-01~CLI-09 블랙박스 계약 감사"]
    Cat --> Matrix["cli-matrix.py<br/>매 턴 실행 스냅샷 계측"]
    Code["저장소 소스 코드"] --> Gates["arch-fitness.py (FF-01~FF-08)<br/>mut-audit.py (AST 변이 테스트)"]
```

```text
engineering-baselines/
├── cli-audit.py · cli_audit/         # CLI-01~CLI-09 블랙박스 계약 감사기
├── cli-catalog.py · cli_catalog/     # ~/githubs/bin 카탈로그 검증기
├── cli-matrix.py · cli_matrix/       # 실험 2 매 턴 명령줄 실행 매트릭스 기록기
├── arch-fitness.py · quality_gates/  # FF-01~FF-08 아키텍처 피트니스 함수 검사기
├── mut-audit.py                      # 무의존성 추상 구문 트리(AST) 변이 테스트 엔진
├── catalog/                          # bin-cli-catalog.json 단일 정본
├── docs/                             # CLI 표준 10선 · 실험 1·2 공통 평가 루브릭 · docsync 원장
└── experiments/                      # 파일럿 계측 데이터 및 리포트
```

---

## 2. 문서 구성 및 공식 CLI 표준 10선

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
- [docs/cli-standards/02-agent-ergonomic-cli-spec.md](docs/cli-standards/02-agent-ergonomic-cli-spec.md) — AI 코딩 에이전트 친화 CLI 규격 (`AE-01` ~ `AE-09`)
- [docs/cli-standards/03-unified-help-and-io-spec.md](docs/cli-standards/03-unified-help-and-io-spec.md) — 통합 6절 도움말 · 공통 동사/옵션 · `JSON Schema 2020-12` 입출력 및 파이프 타입 규격
- [catalog/bin-cli-catalog.json](catalog/bin-cli-catalog.json) — `~/githubs/bin` 58종 명령 선언적 단일 정본 카탈로그
- [`schemas/`](schemas/) — `cli-envelope.v1`, `cli-ndjson-record.v1`, `cli-error.v1`, `cli-catalog.v1` JSON Schema 2020-12 4종
- [templates/cli-contract-checklist-template.md](templates/cli-contract-checklist-template.md) — 신규 CLI 배포 전 계약 점검 체크리스트

---

## 3. CLI 도구 사용법

### 3.1 `cli-audit` (`~/githubs/bin/cli-audit`, `cli_audit/` 7모듈)

외부 패키지 없이 시스템 Python 3.9+ 표준 라이브러리로 실행됩니다.

```bash
# 단일 CLI 감사 (MUST 실패 시 exit 1, SHOULD 경고는 통과)
cli-audit req-lint

# 여러 CLI 동시 감사 + 엄격 모드(WARN도 실패 처리)
cli-audit cli-audit req-lint doctree source-header --strict

# 에이전트/CI 파이프라인용 JSON 출력 + 병렬 실행
cli-audit ./cli-audit.py ./mut-audit.py ./arch-fitness.py --strict --json --jobs 4
```

| 규칙 ID | 수준 | 검사 내용 |
| :--- | :-: | :--- |
| **`CLI-01`** | `MUST` | `--help` 호출 시 종료 코드 `0`과 비어 있지 않은 `stdout` 출력(미처리 크래시 0건) |
| **`CLI-02`** | `SHOULD` | `--version` 호출 시 종료 코드 `0`과 비어 있지 않은 버전 출력(크래시·시그널 종료는 `MUST FAIL`) |
| **`CLI-03`** | `MUST` | `NO_COLOR=1` 환경에서 PTY `--help` 및 미지원 플래그 `stdout`·`stderr` 모두 ECMA-48/C1 이스케이프 `0`건 |
| **`CLI-04`** | `MUST` | 알 수 없는 플래그(`--__cli_audit_invalid_flag__`) 전달 시 정상 비-0 종료 코드(126/127/128+N 제외) 및 미처리 크래시 미노출 |
| **`CLI-05`** | `MUST` | 대상 명령이 `PATH` 또는 파일 경로로 해석되며 실행 권한(`X_OK`) 보유 |
| **`CLI-06`** | `MUST` | `--pipe-probe`/`--catalog` 실행 시 `stdout`이 유효한 `RFC 8259 JSON`/`NDJSON` 봉투이며 제어문자 오염 `0`건 |
| **`CLI-07`** | `MUST` | 파이프 출력이 `schemas/cli-envelope.v1.schema.json` 또는 `cli-ndjson-record.v1.schema.json` 6필드 스키마에 합치 |
| **`CLI-08`** | `SHOULD` | `--help-contract` 지정 시 표준 6절 도움말(`Usage`·`Examples`·`Options`·`Exit Codes`) 및 장식 배너 `0`건 검증 |
| **`CLI-09`** | `MUST` | `--broken-pipe` 지정 시 닫힌 `stdout` 파이프(`SIGPIPE`)를 `BrokenPipeError` 트레이스백 없이 종료 코드 `141`로 정상 처리 |

### 3.2 `cli-catalog` (`~/githubs/bin/cli-catalog`, `cli_catalog/` 4모듈)

`catalog/bin-cli-catalog.json` 단일 정본과 `schemas/*.schema.json`을 읽기 전용으로 조회·검증하는 얇은 카탈로그 명령입니다.

```bash
cli-catalog list --kind self
cli-catalog show req-lint
cli-catalog pipes work-order
cli-catalog schema envelope
cli-catalog verify --strict
cli-catalog list --kind self --json | cli-audit --from-stdin --strict
```

### 3.3 `mut-audit.py` · `arch-fitness.py` (`quality_gates/` 4모듈, 저장소 로컬 실행)

```bash
# AST Mutation Testing (원본 디스크 0바이트 무수정, TCE + sys.settrace 커버리지 가지치기)
./mut-audit.py cli_audit/rules.py --min-score 85 --workers 4 --json

# Git diff 대상 라인만 변이 검사 (CWE-88 방어)
./mut-audit.py cli_audit/rules.py --diff-only HEAD --timeout 30 --json

# Neal Ford Architectural Fitness Functions (FF-01 ~ FF-07) 자기 검증
./arch-fitness.py --strict cli-audit.py mut-audit.py arch-fitness.py cli_audit quality_gates
```

---

## 4. 검증 및 테스트

```bash
/usr/bin/python3 -B -m py_compile cli-audit.py mut-audit.py arch-fitness.py cli_audit/*.py quality_gates/*.py tests/*.py
/usr/bin/python3 -B -m unittest discover -s tests -v
python3 -B -m unittest discover -s tests -v
./arch-fitness.py --strict cli-audit.py mut-audit.py arch-fitness.py cli_audit quality_gates
./cli-audit.py --strict ./cli-audit.py ./mut-audit.py ./arch-fitness.py
ruff check .
source-header lint --strict .
```
