---
title: agent-ergonomic-cli-spec
description: AI 코딩 에이전트와 자동화 파이프라인이 안전하고 결정론적으로 호출할 수 있는 Agent-Ergonomic CLI 설계 규격
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-17'
---

# Agent-Ergonomic CLI 규격 (CLI 표준 #10 — `coralstay` 확장)

> **배경**: 전통적인 CLI 표준(`POSIX`, `GNU`, `clig.dev`)은 터미널 앞에 앉은 **사람**을 주 사용자로 상정합니다. 그러나 Agent OS·소프트웨어 팩토리 환경에서는 **AI 코딩 에이전트(LLM)와 CI 파이프라인**이 CLI의 1급 호출자(First-Class Caller)입니다. 본 문서는 에이전트가 환각·파싱 실패·의도치 않은 파괴적 변경 없이 CLI를 호출하도록 강제하는 추가 계약을 정의합니다.

---

## 1. 사람 중심 CLI vs 에이전트 친화 CLI 차이

| 축 | 사람 중심 CLI (`clig.dev`) | Agent-Ergonomic CLI (추가 계약) |
| :--- | :--- | :--- |
| **출력 형식** | 정렬된 유니코드 표·색상·스피너 | `--json` 또는 `--format ndjson` 고정 스키마 (`schema_version` 포함) |
| **입력/대화** | `Proceed? [y/N]` 프롬프트 대기 | 비-TTY(`!isatty(0)`)에서는 **절대 블록 대기 금지** — 명시적 플래그(`--yes`/`--apply`) 없으면 안전하게 실패 |
| **부작용 통제** | 실행 즉시 파일·원격 상태 변경 | **2단계 실행**: 기본 `dry-run` / `plan` 미리보기 ➔ `--apply` 명시 시에만 쓰기 실행 |
| **오류 메시지** | "Error: failed" 짧은 한 줄 | **원인 + 문제 대상 + 정확한 복구 명령(Next Action)** 을 구조화해 제공 |
| **출력 길이** | 화면 가득 로그 덤프 | 컨텍스트 윈도우 보호 — 요약 카운트 + 문제 항목 중심 출력(`--limit`, `--quiet`, `--verbose`) |
| **멱등성** | 재실행 시 중복 생성·충돌 가능 | 동일 입력 재실행 시 동일 상태 수렴(Idempotent) 또는 명시적 conflict 코드 반환 |

---

## 2. 필수 설계 규칙 (`AE-01` ~ `AE-08`)

### `AE-01`: 기계 판독 출력 (`--json` / `schema_version`)
- **SHOULD**: 상태 조회·검사·목록형 명령은 `--json` 플래그를 제공해야 합니다.
- **MUST** (`--json` 제공 시): `stdout`에는 **유효한 JSON 텍스트만** 출력합니다. 경고·진행 로그·배너는 `stderr`로 보내 파서(`jq`, `json.loads`)가 깨지지 않게 해야 합니다.
- **SHOULD**: 최상위 객체에 `"schema_version"`, `"tool"`, `"status"`(또는 `"verdict"`), `"summary"`, `"items"`/`"results"` 필드를 일관되게 포함합니다.

```json
{
  "schema_version": 1,
  "tool": "cli-audit",
  "verdict": "PASS",
  "summary": { "targets": 1, "pass": 5, "warn": 0, "fail": 0 },
  "results": []
}
```

### `AE-02`: 비대화형(Non-Interactive) 안전성
- **MUST**: `stdin`이 TTY가 아니거나 `CI=true` / `--non-interactive` 환경에서는 사용자 입력을 기다리며 무한 대기(Hang)해서는 안 됩니다(`MUST NOT`).
- **MUST**: 페이저(`less`), 인터랙티브 TUI, 애니메이션 스피너는 비-TTY 출력 시 자동 비활성화해야 합니다.

### `AE-03`: 2단계 변경 계약 (`dry-run` / `plan` ➔ `--apply`)
- **SHOULD**: 파일 대량 수정, 심볼릭 링크 변경, Git 커밋/푸시, 외부 API 쓰기 등 부작용이 있는 명령은 **기본값으로 미리보기(dry-run) 또는 별도 `plan` 서브커맨드**를 제공하고, 실제 적용에는 `--apply` 또는 `--write` 플래그를 요구합니다.
- **MUST**: `--dry-run`은 디스크·네트워크 상태를 일체 변경하지 않고, 실제 실행 시 발생할 변경 집합(diff/목록)을 정확히 보고해야 합니다.

### `AE-04`: 실행 가능한 복구 지침이 담긴 오류 (Actionable Errors)
- **SHOULD**: 오류 메시지(`stderr`)에는 아래 3요소를 담습니다:
  1. **무엇이 실패했는가** (규칙 ID 또는 실패 대상 경로)
  2. **왜 실패했는가** (기대값 vs 실제값)
  3. **어떻게 고치는가** (바로 복사해 실행할 수 있는 명령 또는 수정 방법)

```text
[FAIL] CLI-03 (NO_COLOR): ANSI escape sequence detected in output while NO_COLOR=1.
  Target : /Users/flynn_macpro/githubs/bin/mytool
  Fix    : Disable ANSI color output when os.environ.get("NO_COLOR") is non-empty.
```

### `AE-05`: 결정론적 정렬과 재현성
- **MUST**: 파일 탐색·규칙 검사·JSON 배열 출력은 파일시스템 순회 순서(`os.listdir` 등 비결정적 순서)에 의존하지 않고 **사전순 또는 규칙 ID순으로 결정론적 정렬**해야 합니다.

### `AE-06`: 제한된 출력과 컨텍스트 예산 존중
- **SHOULD**: 에이전트의 컨텍스트 윈도우를 낭비하지 않도록 기본 출력은 요약 + 실패 항목 위주로 간결하게 유지하고, 전체 덤프가 필요할 때만 `--verbose`를 사용합니다.

### `AE-07`: 타임아웃·시그널·원자적 쓰기
- **MUST**: 외부 프로세스나 네트워크를 호출하는 CLI는 명시적 `--timeout` 옵션과 합리적 기본 상한을 두어 에이전트 호출이 영구 정지되지 않게 합니다.
- **SHOULD**: 파일 생성/갱신은 임시 파일에 쓰고 `os.replace()`로 원자적으로 교체해 중간 중단(`SIGINT`) 시 파일 손상을 막습니다.

### `AE-08`: 자기 기술적 도움말 (`--help`)
- **MUST**: `--help` 출력의 첫 20줄 안에 **한 줄 목적 설명, 대표 실행 예시(Examples), 핵심 옵션 목록**이 들어 있어야 합니다. 에이전트는 소스 코드를 열기 전에 `--help`만으로 도구를 올바르게 호출할 수 있어야 합니다.

### `AE-09`: 명령줄 인터페이스 간 파이프 전용 통신 제약 (`CLI-to-CLI Pipe-Only Invariant`)
- **MUST**: 명령줄 도구(`Command-Line Interface`)는 오직 다른 명령줄 도구와 **표준 스트림 파이프(`stdin` · `stdout` · `stderr`) 및 종료 코드(`0` 통과 · `1` 도메인 위반 · `2` 인자·입출력 오류 · `130` `SIGINT` · `141` `SIGPIPE`)** 로만 통신해야 합니다.
- **MUST NOT (타 도구 내부 패키지 직접 임포트 금지)**: 한 명령줄 도구 저장소는 다른 명령줄 도구 저장소의 내부 패키지(`reqlint`, `source_header_core`, `ckpt_core`, `toolchain`, `cli_audit`, `quality_gates`, `kray`, `doctree`)를 직접 `import`하거나 상위 경로(`../`) `importlib` 동적 로더로 우회 호출해서는 안 됩니다.
- **MUST NOT (비-파이프 프로세스 간 통신 금지)**: 명령줄 도구 간 통신을 위해 로컬 백그라운드 데몬, 소켓(`socket` · `socketserver`), 로컬 `HTTP` 서버(`http.server`), 원격 프로시저 호출(`xmlrpc`), 공유 메모리(`multiprocessing.shared_memory` · `managers` · `connection`)를 사용해서는 안 됩니다. *(예외: 운영체제 하드웨어 보안 키 세션을 유지해야 하는 `enclave-ssh-queue` 등 명시적으로 분리된 하드웨어 에이전트 저장소는 별도 경계로 관리합니다.)*
- **MUST (`AE-01` 정준 파이프 봉투 준수)**: 파이프 데이터 교환 시 `--format json`(`--json` 별칭 허용) 또는 `--format ndjson` 출력의 `stdout`에는 오직 유효한 `RFC 8259 UTF-8 JSON`만 방출하며 최상위 봉투 키(`schema_version`, `tool`, `verdict`, `summary`, `items`)를 일관되게 포함해야 합니다. 진단·진행 로그·오류는 반드시 `stderr`로 분리합니다.

---

## 3. 자동 검증 연계

| 규칙 ID | 검증 주체 | 검증 내용 |
| :--- | :--- | :--- |
| `CLI-01` (`--help` `exit 0` + 비어 있지 않은 `stdout`) | [`cli-audit.py`](../../cli-audit.py) | `AE-08` · GNU/POSIX 기본 계약 |
| `CLI-02` (`--version` 응답 확인) | [`cli-audit.py`](../../cli-audit.py) | GNU CLI Standards · SemVer 확인 |
| `CLI-03` (`NO_COLOR=1` 시 ANSI `\x1b[` 0건) | [`cli-audit.py`](../../cli-audit.py) | `no-color.org` · `AE-01`/`AE-02` 파이프 청결성 |
| `CLI-04` (미지원 플래그 시 비-0 종료 & Traceback 미노출) | [`cli-audit.py`](../../cli-audit.py) | POSIX §12.2 · `sysexits(3)` · `AE-04` |
| `CLI-05` (PATH/경로 해석 및 실행 권한 `X_OK`) | [`cli-audit.py`](../../cli-audit.py) | 배포·심볼릭 링크 무결성 (`bin/`) |
| `CLI-06` (`--pipe-probe` `RFC 8259 JSON`/`NDJSON` 봉투 및 `stderr` 분리) | [`cli-audit.py`](../../cli-audit.py) | `AE-01` · `AE-09` 파이프 데이터 계약 블랙박스 검증 |
| `CLI-07` (`JSON Schema Draft 2020-12` 6필드 봉투 · 줄바꿈 구분 JSON 스키마) | [`cli-audit.py`](../../cli-audit.py) | `03-unified-help-and-io-spec.md` §3 스키마 계약 |
| `CLI-08` (표준 6절 도움말 및 장식 배너 금지) | [`cli-audit.py`](../../cli-audit.py) | `03-unified-help-and-io-spec.md` §1 `AE-08` |
| `CLI-09` (닫힌 파이프 `EPIPE`/`SIGPIPE` 표준 오류 무오염 및 POSIX `141`/`-13` 종료) | [`cli-audit.py`](../../cli-audit.py) | `AE-07` · `AE-09` 파이프 버퍼·스트리밍 위생 검증 |
| `FF-08` (타 CLI 내부 패키지 임포트 · 비-파이프 소켓/공유메모리 IPC 차단) | [`arch-fitness.py`](../../arch-fitness.py) | `AE-09` 명령줄 간 파이프 전용 통신 정적 추상 구문 트리 강제 |
