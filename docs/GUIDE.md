---
title: engineering-baselines-guide
description: CLI 표준 10선·설계 결정(Why·How·Verify·Limit)·cli-audit·cli-catalog·cli-matrix·mut-audit·arch-fitness 상세 아키텍처 및 운영 가이드
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---
<!--
[왜] 루트 README.md의 통일 가독성 분량 상한을 지키면서 설계 결정(Why · How · Verify · Limit), 공식 CLI 표준 10선 외부 출처, cli-audit·cli-catalog·cli-matrix·mut-audit·arch-fitness 상세 명령어와 검증 절차를 무손실로 보존한다.
[동작] 입력: CLI 대상 실행 파일·선언적 카탈로그·세션 트랜스크립트·Python 소스 경로 → 처리: 블랙박스 계약 감사(CLI-01~CLI-09), 카탈로그 정합성 조회·검증, 매 턴 매트릭스 집계 및 6축 루브릭 채점, 추상 구문 트리(AST) 변이 테스트 및 아키텍처 피트니스 함수(FF-01~FF-08) 실행 → 출력: 사람용 표·RFC 8259 JSON·NDJSON·표준 종료 코드.
[확인] /usr/bin/python3 -B -m unittest discover -s tests -v, python3 -B -m unittest discover -s tests -v, ./arch-fitness.py --strict, ./cli-audit.py --strict, ruff check ., source-header lint --strict ., docsync check . --strict 실행으로 검증한다.
[한계] cli-audit은 부작용 없는 읽기 전용 프로브만 호출하며, 쓰기 서브커맨드의 --dry-run·멱등성·도메인 출력 정확성과 정적 추상 구문 트리 범위 밖의 동적 임포트는 각 도구 자체 테스트로 별도 검증해야 한다.
-->

# engineering-baselines 상세 아키텍처 및 운영 가이드

사람·파이프·지속적 통합(CI)·코딩 에이전트가 함께 쓰는 **명령줄 인터페이스(CLI) 표준 10선**과 **Agent-Ergonomic CLI 규격**을 정본으로 유지하고, 실제 실행 파일의 블랙박스 계약을 검증하는 **`cli-audit`**, 단일 정본 카탈로그 조회기 **`cli-catalog`**, 매 턴 실행 매트릭스 기록기 **`cli-matrix`**, 무의존성 품질 게이트(**`mut-audit.py`**, **`arch-fitness.py`**)의 설계·사용·검증 절차를 정리한 상세 가이드입니다.

> **3대 공학 표준 원서 저장소 분리 안내**
> - **`SWEBOK® Guide V4.0a` · `PMBOK® Guide 8th Edition` · `Software Testing` 국제 표준(`ISO 29119` · `ISTQB CTFL v4.0.1 / CT-AI v2.0` · `IEEE 1012-2024` · `OWASP ASVS v5.0.0`)** 원서와 기준서는 전용 저장소 **[`coralstay/engineering-standards`](https://github.com/coralstay/engineering-standards)** 로 분리 관리합니다.
> - 요구사항 공학 표준(`ISO/IEC/IEEE 29148` · `EARS` · `RTM`)과 `req-lint`는 **[`coralstay/requirements-engineering`](https://github.com/coralstay/requirements-engineering)** 에서 관리합니다.

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 워크스페이스(`~/githubs/bin/*`, [`catalog/bin-cli-catalog.json`](../catalog/bin-cli-catalog.json) 기준 78종: 자체 19 · 오픈소스 39 · 내장 20)에 명령줄 도구가 늘어나면서 `--help`, `--version`, `NO_COLOR`, 비-TTY 안전성, 오류 종료 코드, `--json` 출력 같은 기본 인터페이스 계약과 코드 품질(변이 점수·아키텍처 결합도·Python 3.9 호환성)이 도구마다 어긋나는 드리프트가 발생합니다. 업계 표준 10선과 자동 블랙박스·정적·변이 품질 게이트로 품질 바닥선을 고정합니다. |
| **2. 어떻게 동작하는가 (`How`)** | 1) **CLI 표준 규격서 ([`docs/cli-standards/`](cli-standards/), [`templates/`](../templates/))**: POSIX.1-2024 §12.2 · GNU CLI · `clig.dev` · 12-Factor CLI · XDG · `NO_COLOR`/`FORCE_COLOR` · BSD `sysexits(3)` · RFC 2119/8174 · SemVer/Conventional Commits · Agent-Ergonomic CLI 규격(`AE-01`~`AE-09`)과 배포 전 체크리스트를 정의합니다.<br>2) **블랙박스 CLI 감사기 ([`cli-audit.py`](../cli-audit.py) + `cli_audit/` 9개 모듈)**: 시스템 Python 3.9 이상 표준 라이브러리만으로 대상 CLI를 비대화형(`stdin=DEVNULL`, PTY/PIPE 선택) 실행해 `CLI-01`~`CLI-09`를 판정하고 사람용 표 또는 `RFC 8259` `--json` 리포트를 출력합니다(`~/githubs/bin/cli-audit` 심볼릭 링크 제공).<br>3) **단일 정본 카탈로그 및 매트릭스 기록기 ([`cli-catalog.py`](../cli-catalog.py) + `cli_catalog/` 4개 모듈, [`cli-matrix.py`](../cli-matrix.py) + `cli_matrix/` 5개 모듈)**: `catalog/bin-cli-catalog.json`과 `schemas/` 5종 스키마를 검증·조회하고, 실험 1·2 매 턴 스냅샷(`NDJSON`)을 기록해 [`docs/experiment-rubric.md`](experiment-rubric.md) 공통 6축 기준으로 자동 채점합니다.<br>4) **저장소 로컬 품질 게이트 ([`mut-audit.py`](../mut-audit.py), [`arch-fitness.py`](../arch-fitness.py), `quality_gates/` 18개 모듈)**: 외부 의존성 없이 추상 구문 트리(AST) 변이 테스트(TCE · 커버리지 가지치기 · Shadow/MetaPath 격리)와 Neal Ford 아키텍처 피트니스 함수(`FF-01`~`FF-08` · Tarjan 강연결 요소(SCC) · 멀티셋 래칫 베이스라인)를 실행합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | • `/usr/bin/python3 -B -m unittest discover -s tests -v` (Python 3.9.6 호환 전수 통과)<br>• `python3 -B -m unittest discover -s tests -v` 및 `pytest -p no:cacheprovider` (단위 + Hypothesis 속성 기반 테스트 + 고급 품질 게이트 전수 통과)<br>• `./arch-fitness.py --strict cli-audit.py mut-audit.py arch-fitness.py cli_audit quality_gates` (0건)<br>• `ruff check .`, `source-header lint --strict .` (`0건`), `docsync check . --strict` (`0건`) 및 `./cli-audit.py --strict ./cli-audit.py ./mut-audit.py ./arch-fitness.py` 자기 감사 통과 |
| **4. 적용 경계 및 한계 (`Limit`)** | • `cli-audit`은 부작용 없는 읽기 전용 프로브(`--help`, `--version`, 미지원 플래그, `--pipe-probe`, `--broken-pipe`)만 호출합니다. 쓰기 서브커맨드의 `--dry-run`·멱등성·도메인 출력 정확성은 각 도구 자체 테스트 책임입니다.<br>• `mut-audit.py`와 `arch-fitness.py`는 저장소 로컬 진입점으로 제공되며(`~/githubs/bin/` 전역 심볼릭 링크는 별도 `bin`/`dev-toolchain` 등록 대상), 정적 추상 구문 트리(AST) 범위 밖의 동적 임포트나 비결정적 입출력 테스트는 각 도구별 격리 픽스처가 필요합니다. |

---

## 2. 패키지 아키텍처 및 모듈 구성

| 진입점 / 패키지 | 구성 파일 | 역할 |
| :--- | :--- | :--- |
| **`cli-audit.py` · `cli_audit/`** | `cli.py`, `models.py`, `pipe_rules.py`, `probe.py`, `render.py`, `resolver.py`, `rules.py`, `sanitize.py`, `schema_rules.py` | `CLI-01`~`CLI-09` 블랙박스 계약 감사 파사드 및 순수 평가·프로브·살균·렌더링 계층 |
| **`cli-catalog.py` · `cli_catalog/`** | `cli.py`, `models.py`, `queries.py`, `render.py` | [`catalog/bin-cli-catalog.json`](../catalog/bin-cli-catalog.json) 단일 정본 조회·파이프 탐색·심볼릭 링크 정합성 검증 |
| **`cli-matrix.py` · `cli_matrix/`** | `cli.py`, `collector.py`, `parser.py`, `render.py`, `snapshot.py` | 트랜스크립트 수집, 셸 파이프 파싱, `SHA-256` 무결성 턴 스냅샷(`NDJSON`), 6축 루브릭 채점 |
| **`arch-fitness.py` · `mut-audit.py` · `quality_gates/`** | `fitness*.py`(9종), `mutation*.py`(8종), `fault_harness.py`, `shared.py` | 아키텍처 피트니스 함수(`FF-01`~`FF-08`), Tarjan SCC 순환 탐지, Python 3.9 검사, 추상 구문 트리(AST) 변이 테스트 엔진 |
| **`cli_runtime.py`** | 공유 런타임 보조 모듈 | 인자 파서 살균(`SanitizingArgumentParser`), 시그널(`SIGINT`/`SIGTERM`/`SIGPIPE`) 취소 가드 |

---

## 3. 공식 CLI 표준 10선 및 문서 목록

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
- [`docs/cli-standards/01-canonical-cli-standards.md`](cli-standards/01-canonical-cli-standards.md) — CLI 표준·가이드라인 10선 비교 및 `MUST`/`SHOULD` 계약
- [`docs/cli-standards/02-agent-ergonomic-cli-spec.md`](cli-standards/02-agent-ergonomic-cli-spec.md) — AI 코딩 에이전트 친화 CLI 규격 (`AE-01` ~ `AE-09`) 및 `FF-08` 파이프 전용 격리 보안 경계
- [`docs/cli-standards/03-unified-help-and-io-spec.md`](cli-standards/03-unified-help-and-io-spec.md) — 통합 6절 도움말 · 공통 동사/옵션 · `JSON Schema 2020-12` 입출력 및 파이프 타입 규격
- [`docs/experiment-rubric.md`](experiment-rubric.md) — AI로 개발하기 실험 1·2 단일 공통 평가 루브릭(6대 축 · 0~3점 행동 앵커 · 참고 원전 7종 · 반증 기준)
- [`docs/pilot-matrix-sample.md`](pilot-matrix-sample.md) — `cli-matrix` 57턴·1,901회 호출 파일럿 실측 리포트
- [`docs/docsync/VERIFICATION.md`](docsync/VERIFICATION.md) — `docsync` 기계 실측 검증 리포트
- [`catalog/bin-cli-catalog.json`](../catalog/bin-cli-catalog.json) — `~/githubs/bin` 횡단 명령 선언적 단일 정본 카탈로그
- [`schemas/`](../schemas/) — `cli-envelope.v1`, `cli-ndjson-record.v1`, `cli-error.v1`, `cli-catalog.v1`, `cli-turn-snapshot.v1` JSON Schema 2020-12 5종
- [`templates/cli-contract-checklist-template.md`](../templates/cli-contract-checklist-template.md) — 신규 CLI 배포 전 계약 점검 체크리스트

---

## 4. CLI 도구 상세 사용법

### 4.1 `cli-audit` (`~/githubs/bin/cli-audit`, `cli_audit/` 9개 모듈)

외부 패키지 없이 시스템 Python 3.9 이상 표준 라이브러리로 실행됩니다.

```bash
# 단일 CLI 감사 (MUST 실패 시 exit 1, SHOULD 경고는 통과)
cli-audit req-lint

# 여러 CLI 동시 감사 + 엄격 모드(WARN도 실패 처리)
cli-audit cli-audit req-lint doctree source-header --strict

# 에이전트/CI 파이프라인용 JSON 출력 + 병렬 실행
cli-audit ./cli-audit.py ./mut-audit.py ./arch-fitness.py --strict --json --jobs 4

# 카탈로그 전체 자체 도구에 대해 6절 도움말·파이프·SIGPIPE 포함 감사
cli-audit --catalog --help-contract --broken-pipe --strict
```

| 규칙 ID | 수준 | 검사 내용 | 근거 규격 · 스키마 |
| :--- | :-: | :--- | :--- |
| **`CLI-01`** | `MUST` | `--help` 호출 시 종료 코드 `0`과 비어 있지 않은 `stdout` 출력(미처리 크래시 0건) | [`01-canonical-cli-standards.md`](cli-standards/01-canonical-cli-standards.md) |
| **`CLI-02`** | `SHOULD` | `--version` 호출 시 종료 코드 `0`과 비어 있지 않은 버전 출력(크래시·시그널 종료는 `MUST FAIL`) | [`01-canonical-cli-standards.md`](cli-standards/01-canonical-cli-standards.md) |
| **`CLI-03`** | `MUST` | `NO_COLOR=1` 환경에서 PTY `--help` 및 미지원 플래그 `stdout`·`stderr` 모두 ECMA-48/C1 이스케이프 `0`건 | [`01-canonical-cli-standards.md`](cli-standards/01-canonical-cli-standards.md) |
| **`CLI-04`** | `MUST` | 알 수 없는 플래그(`--__cli_audit_invalid_flag__`) 전달 시 정상 비-0 종료 코드(126/127/128+N 제외) 및 미처리 크래시 미노출 | [`02-agent-ergonomic-cli-spec.md`](cli-standards/02-agent-ergonomic-cli-spec.md) |
| **`CLI-05`** | `MUST` | 대상 명령이 `PATH` 또는 파일 경로로 해석되며 실행 권한(`X_OK`) 보유 | [`02-agent-ergonomic-cli-spec.md`](cli-standards/02-agent-ergonomic-cli-spec.md) |
| **`CLI-06`** | `MUST` | `--pipe-probe`/`--catalog` 실행 시 `stdout`이 유효한 `RFC 8259 JSON`/`NDJSON` 봉투이며 제어문자 오염 `0`건 | [`02-agent-ergonomic-cli-spec.md`](cli-standards/02-agent-ergonomic-cli-spec.md) |
| **`CLI-07`** | `MUST` | 파이프 출력이 [`cli-envelope.v1.schema.json`](../schemas/cli-envelope.v1.schema.json) 또는 [`cli-ndjson-record.v1.schema.json`](../schemas/cli-ndjson-record.v1.schema.json) 6필드 스키마에 합치 | [`03-unified-help-and-io-spec.md`](cli-standards/03-unified-help-and-io-spec.md) |
| **`CLI-08`** | `SHOULD` | `--help-contract` 지정 시 표준 6절 도움말(`Usage`·`Examples`·`Options`·`Exit Codes`) 및 장식 배너 `0`건 검증 | [`03-unified-help-and-io-spec.md`](cli-standards/03-unified-help-and-io-spec.md) |
| **`CLI-09`** | `MUST` | `--broken-pipe` 지정 시 닫힌 `stdout` 파이프(`SIGPIPE`)를 `BrokenPipeError` 트레이스백 없이 종료 코드 `141`로 정상 처리 | [`03-unified-help-and-io-spec.md`](cli-standards/03-unified-help-and-io-spec.md) |

### 4.2 `cli-catalog` (`~/githubs/bin/cli-catalog`, `cli_catalog/` 4개 모듈)

[`catalog/bin-cli-catalog.json`](../catalog/bin-cli-catalog.json) 단일 정본과 [`schemas/`](../schemas/) 스키마를 읽기 전용으로 조회·검증합니다.

```bash
cli-catalog list --kind self
cli-catalog show req-lint
cli-catalog pipes work-order
cli-catalog schema envelope
cli-catalog verify --strict
cli-catalog list --kind self --json | cli-audit --from-stdin --strict
```

### 4.3 `cli-matrix` (`~/githubs/bin/cli-matrix`, `cli_matrix/` 5개 모듈)

[`docs/experiment-rubric.md`](experiment-rubric.md)의 실험 1(`EXP-1`)과 실험 2(`EXP-2`) 공통 6축 기준으로 매 턴 스냅샷(`NDJSON`)을 기록하고 매트릭스·루브릭 채점을 산출합니다. 실측 표본은 [`docs/pilot-matrix-sample.md`](pilot-matrix-sample.md)에 있습니다.

```bash
cli-matrix capture --source /path/to/transcript.jsonl --experiment EXP-1 --arm hooks-strict --task TASK-01 --out experiments/raw/exp1-task01.ndjson --json
cli-matrix capture --source /path/to/transcript.jsonl --experiment EXP-2 --arm cli-only --task TASK-01 --out experiments/raw/exp2-task01.ndjson --json
cli-matrix capture --record-cmd "cli-catalog list --kind self --json | jq '.summary'" --json
cli-matrix report experiments/raw/exp2-task01.ndjson --format markdown
cli-matrix rubric experiments/raw/exp2-task01.ndjson --json
```

### 4.4 `mut-audit.py` · `arch-fitness.py` (`quality_gates/` 18개 모듈, 저장소 로컬 실행)

```bash
# AST Mutation Testing (원본 디스크 0바이트 무수정, TCE + sys.settrace 커버리지 가지치기)
./mut-audit.py cli_audit/rules.py --min-score 85 --workers 4 --json

# Git diff 대상 라인만 변이 검사 (CWE-88 방어)
./mut-audit.py cli_audit/rules.py --diff-only HEAD --timeout 30 --json

# Neal Ford Architectural Fitness Functions (FF-01 ~ FF-08) 자기 검증
./arch-fitness.py --strict cli-audit.py mut-audit.py arch-fitness.py cli_audit quality_gates
```

---

## 5. 검증 및 테스트 명령

```bash
# 1. 문법 컴파일 및 시스템 Python 3.9 / 현재 Python 3 단위 테스트
/usr/bin/python3 -B -m py_compile cli-audit.py cli-catalog.py cli-matrix.py mut-audit.py arch-fitness.py cli_runtime.py cli_audit/*.py cli_catalog/*.py cli_matrix/*.py quality_gates/*.py tests/*.py
/usr/bin/python3 -B -m unittest discover -s tests -v
python3 -B -m unittest discover -s tests -v

# 2. 고속 핵심 회귀 스위트 (cli-matrix + 루브릭 원전 + 게이트 진입점)
python3 -B -m unittest tests/test_cli_matrix.py tests/test_cli_gates_entrypoints.py -v

# 3. 아키텍처 피트니스 · CLI 자기 감사 · 린터 · 문서 정합성
./arch-fitness.py --strict cli-audit.py mut-audit.py arch-fitness.py cli_audit quality_gates
./cli-audit.py --strict ./cli-audit.py ./mut-audit.py ./arch-fitness.py
ruff check .
source-header lint --strict .
docsync check . --strict
```
