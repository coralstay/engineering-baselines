---
title: unified-help-and-io-spec
description: ~/githubs/bin 횡단 자체 제작 명령줄 도구 공통 도움말 6절 규약 · 동사/옵션 사전 · JSON Schema 2020-12 입출력 및 파이프 타입 명세서
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-17'
updated_date: '2026-12-17'
---

# 명령줄 인터페이스 통합 도움말 · 어휘 · 입출력 규격 (CLI 표준 확장)

> **목적**: `~/githubs/bin/` 아래 여러 저장소에서 개별 제작된 자체 명령줄 도구들이 서로 다른 도움말 서식, 옵션 이름, 파이프 입출력 형식으로 파편화되는 것을 막고, **단일 선언적 명세([`bin-cli-catalog.json`](../../catalog/bin-cli-catalog.json))와 JSON Schema 2020-12 스키마 4종**으로 일관된 사용자 경험과 기계 검증을 강제합니다.
> **기준 문서**: [01-canonical-cli-standards.md](./01-canonical-cli-standards.md) · [02-agent-ergonomic-cli-spec.md](./02-agent-ergonomic-cli-spec.md)
> **규범 언어**: `MUST` · `MUST NOT` · `SHOULD` · `MAY`는 RFC 2119 / RFC 8174 정의를 따릅니다.

---

## 1. 표준 6절 도움말(`--help`) 템플릿 (`CLI-08`)

모든 자체 제작 명령줄 도구는 `-h` / `--help` 실행 시 장식 배너(`====` 20자 이상 반복선)나 장식 이모지 없이 아래 **고정 6절 순서**로 `stdout`에 출력해야 합니다(`SHOULD`, 신규 도구 `MUST`).

```text
<tool> — <한 줄 목적 요약 (마침표 없이 간결하게)>

Usage:
  <tool> <command> [options] [arguments...]

Examples:
  <tool> status --json
  <upstream> --format ndjson | <tool> check --from-stdin --json

Commands:
  status        현재 상태를 읽기 전용으로 점검
  check         대상 파일 또는 표준 입력의 규격 위반을 검사

Options:
  -h, --help                 이 도움말을 출력하고 종료
  -V, --version              도구 이름과 버전(SemVer)을 한 줄로 출력
  --format text|json|ndjson  출력 형식 지정 (기본값: text)
  --json                     RFC 8259 JSON 파이프 봉투 출력 (--format json 단축)
  --from-stdin               표준 입력(일반 줄 · JSON 봉투 · NDJSON)에서 대상 수신
  --dry-run                  파일·외부 상태를 변경하지 않고 예정 변경만 미리보기

Exit Codes:
  0    정상 완료 또는 검증 통과
  1    도메인 규칙 위반 또는 실행 실패
  2    알 수 없는 옵션 · 인자 형식 오류 · 잘못된 입력
  130  사용자 인터럽트(SIGINT)
  141  하류 파이프 조기 종료(SIGPIPE)

Environment:
  NO_COLOR   비어 있지 않은 값 설정 시 ANSI/OSC 제어 시퀀스 출력 금지
```

### 도움말 작성 필수 규칙
- **MUST**: 첫 줄은 `<도구명> — <한 줄 목적>` 형식이어야 합니다.
- **MUST**: `Usage:`, `Examples:`, `Options:`, `Exit Codes:` 절 표제를 포함해야 합니다(하위 명령어가 있으면 `Commands:`, 위치 인자만 있으면 `Arguments:` 절을 추가).
- **MUST**: `Examples:` 절에는 바로 복사해 실행할 수 있는 예시 2건 이상을 적고, 파이프 조합이 가능한 도구는 `|` 파이프 예시를 1건 이상 포함해야 합니다.
- **MUST NOT**: 등호(`=`)·별표(`*`)·박스 문자로 20자 이상의 장식 배너를 넣지 않습니다.

---

## 2. 공통 동사(Subcommand) 및 공통 옵션 사전

### 2.1 표준 하위 명령어 동사 사전

| 표준 동사 | 의미 | 부작용 |
| :--- | :--- | :--- |
| `status` | 설치·링크·런타임·동기화 상태를 읽기 전용으로 점검 | 없음 (읽기 전용) |
| `list` | 관리 대상 목록을 결정론적 정렬로 출력 | 없음 (읽기 전용) |
| `show` | 단일 항목의 상세 정의·명세 출력 | 없음 (읽기 전용) |
| `check` / `lint` | 규격·문법·계약 위반 여부를 검사(위반 시 종료 코드 `1`) | 없음 (읽기 전용) |
| `verify` | 카탈로그·매니페스트·추적성 매트릭스 정합성 교차 검증 | 없음 (읽기 전용) |
| `plan` | 실행 계획·위상 정렬·미리보기 산출 | 없음 (읽기 전용) |
| `apply` / `install` | 승인된 변경 또는 훅·도구 설치 적용 | 쓰기 (`--dry-run` 선행 지원 `SHOULD`) |
| `remove` / `uninstall` | 설치된 심볼릭 링크·설정 제거 | 쓰기 (`--dry-run` · `--yes` 지원 `MUST`) |

### 2.2 전 도구 공통 옵션 규약

| 옵션 | 수준 | 동작 계약 |
| :--- | :-: | :--- |
| `-h`, `--help` | `MUST` | 표준 6절 도움말을 `stdout`으로 출력하고 `exit 0` |
| `-V`, `--version` | `SHOULD` | `<tool> <SemVer>` 1줄을 `stdout`으로 출력하고 `exit 0` |
| `--format <fmt>` | `MUST` (조회/검사) | `text`, `json`, 선택적 `ndjson` 중 선택 (기본 `text`) |
| `--json` | `MUST` (조회/검사) | `--format json`과 동일한 단축 플래그 |
| `--from-stdin` | `SHOULD` (파이프 소비자) | 표준 입력(`stdin`)에서 일반 줄·5키 JSON 봉투·NDJSON 스트림을 유계 크기(기본 2 MiB)로 수신. 기존 도구별 `--files-from -` · `--targets-from -`는 하위 호환 별칭으로 유지 가능 |
| `--dry-run` | `SHOULD` (쓰기 도구) | 디스크·원격 상태를 변경하지 않고 예정 변경 목록을 출력 |
| `--strict` | `SHOULD` (감사/린터) | 경고(`WARN`)를 실패(`FAIL`, `exit 1`)로 승격 |

---

## 3. JSON Schema Draft 2020-12 입출력 계약 (`CLI-07`)

모든 기계 판독 출력(`--format json`, `--json`, `--format ndjson`)은 `schemas/` 아래 4개 공식 스키마를 준수해야 합니다.

| 스키마 파일 | 대상 | 핵심 필수 필드 |
| :--- | :--- | :--- |
| [`cli-envelope.v1.schema.json`](../../schemas/cli-envelope.v1.schema.json) | `--format json` / `--json` 최상위 봉투 | `schema_version` (`1`), `tool`, `command`, `verdict` (`PASS`\|`WARN`\|`FAIL`), `summary` (object), `items` (array of object) |
| [`cli-ndjson-record.v1.schema.json`](../../schemas/cli-ndjson-record.v1.schema.json) | `--format ndjson` 레코드 1줄 | `schema_version` (`1`), `tool`, `command`, `verdict` + 도메인 필드(경로는 `path`, 작업 식별자는 `id`, 명령 이름은 `cmd` 우선) |
| [`cli-error.v1.schema.json`](../../schemas/cli-error.v1.schema.json) | 구조화된 오류 출력(`--json` 실패 시) | `schema_version` (`1`), `tool`, `command`, `verdict` (`FAIL`), `error` (`code`, `message`, `target`, `fix`) |
| [`cli-catalog.v1.schema.json`](../../schemas/cli-catalog.v1.schema.json) | 선언적 명령 카탈로그 단일 정본 | `schema_version` (`1`), `catalog_version`, `commands` (자체 도구 목록), `oss_commands`, `pipe_recipes` |

---

## 4. 표준 파이프 데이터 타입 (`stdin_types` / `stdout_types`)

명령줄 도구 간 파이프 합성 가능성을 기계적으로 계산하기 위해 각 도구의 입출력 항목 타입을 아래 7종으로 분류합니다.

| 파이프 타입 | 레코드 핵심 키 | 대표 생산자 | 대표 소비자 |
| :--- | :--- | :--- | :--- |
| `path-list` | `path` (문자열 파일 경로) | `source-header`, `central-docs`, `ck`, `build-diagrams` | `req-lint`, `build-diagrams`, `cli-audit` |
| `task-list` | `id` (태스크 식별자) | `work-order` | `agent-orchestrator` |
| `tool-list` | `cmd` (명령 이름) | `cli-catalog`, `dev-toolchain` | `cli-audit`, `cli-catalog` |
| `audit-report` | `verdict`, `summary`, `items` | `cli-audit`, `req-lint`, `source-header` | `jq`, 상류/하류 게이트 |
| `status-report` | `status` 또는 `installed` | `dev-toolchain`, `git-commit-tool`, `agile-hooks-install`, `dev-toolchain-uninstall`, `krayctl` | `jq`, 모니터링 파이프 |
| `markdown-doc` | 원시 UTF-8 마크다운 텍스트 | `cat`, `rg`, 파일 리다이렉션 | `req-lint check -` |
| `none` | 파이프 표준 입력 미사용 | 단발 조회·수집기 | — |

---

## 5. 단일 정본 카탈로그 조회(`cli-catalog`) 및 자동 감사(`cli-audit`)

- **선언적 카탈로그**: [`catalog/bin-cli-catalog.json`](../../catalog/bin-cli-catalog.json)이 `~/githubs/bin` 횡단 자체 도구와 `@oss` 도구 목록, 파이프 타입, 대표 파이프 조합, `pipe_probe` 명령의 단일 정본입니다.
- **읽기 전용 조회 명령**: `cli-catalog` (`list` · `show` · `pipes` · `schema` · `verify`)가 카탈로그를 사람용 표 또는 5키 JSON/NDJSON으로 조회합니다.
- **자동 검증 게이트**:
  - `cli-catalog verify --strict`로 카탈로그 스키마와 `~/githubs/bin` 심볼릭 링크 정합성을 검증합니다.
  - `cli-audit --catalog --help-contract --strict`로 카탈로그에 등록된 모든 자체 도구에 대해 `CLI-01 ~ CLI-09`를 자동 실행합니다.
  - `cli-catalog list --kind self --json | cli-audit --from-stdin --strict` 형태로 파이프 합성 실행도 동일하게 지원합니다.

---

## 6. 파이프 버퍼 · 스트리밍 · 조기 종료(`CLI-09`) 규약

단일 JSON 문자열 일괄 출력은 소형 응답(`<= 1 MiB`)에 적합하지만, 대규모 순회·장기 추적·하류 조기 종료(`| head -n 5`)에서는 교착 상태·타임아웃 0바이트 유실·표준 입력 상한(`2 MiB`) 초과가 발생합니다. 모든 자체 제작 도구는 아래 4원칙을 준수해야 합니다.

1. **표준 입력 유계 상한 (`MUST`)**: `--from-stdin` 소비자는 표준 입력을 `2 MiB` 상한으로 제한해 읽고, 초과 시 사용법/입력 오류(종료 코드 `2`)와 복구 지침을 `stderr`로 반환합니다.
2. **진정한 줄바꿈 구분 JSON 스트리밍 (`MUST`)**: `--format ndjson` 출력은 전체 문자열을 `"\n".join(...)`으로 메모리에 모으지 않고 레코드 1건씩 `flush=True`로 즉시 방출합니다.
3. **닫힌 파이프 무오염 종료 (`CLI-09`, `MUST`)**: 하류 파이프가 닫힌 상태에서 `stdout` 쓰기 시 `BrokenPipeError` 트레이스백이나 `Exception ignored` 문구를 `stderr`에 남기지 않고, POSIX 표준 종료 코드 **`141`**(또는 커널 시그널 `-13`)로 즉시 종료합니다.
4. **대용량 아티팩트 포인터 분리 (`SHOULD`)**: 단일 출력이 `1 MiB`를 넘을 수 있는 리포트·바이너리·장기 트레이스는 `--output <경로>` 파일로 기록하고, `stdout`에는 경로·건수·체크섬 요약 JSON만 출력합니다.
