---
title: cli-standards-canonical-10
description: POSIX·GNU·clig.dev·12-Factor·XDG·NO_COLOR·sysexits·RFC 2119·SemVer·Agent-Ergonomic CLI 표준 10선 기준서
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# CLI 표준 기준서 — 표준·가이드라인 10선

> **목적**: `coralstay` 워크스페이스에서 제작하는 모든 CLI 도구(`bin/*`, `doctree`, `req-lint`, `source-header`, `dev-toolchain`, `krayctl`, `cli-audit` 등)가 **사람·파이프·CI·AI 코딩 에이전트 모두에게 예측 가능하게 동작하도록** 업계 표준과 실무 가이드라인 10선을 단일 기준으로 통합합니다.
> **규범 언어**: 본 문서의 `MUST` · `MUST NOT` · `SHOULD` · `MAY`는 [RFC 2119](https://www.rfc-editor.org/info/rfc2119/) 및 [RFC 8174](https://www.rfc-editor.org/info/rfc8174/)의 정의를 따릅니다.

---

## 1. CLI 표준·가이드라인 10선 총괄표

| # | 표준 / 가이드라인 | 성격 | 공식 URL | 핵심 기준 요약 |
| :-: | :--- | :--- | :--- | :--- |
| **01** | **POSIX.1-2024 Utility Syntax Guidelines (§12.2)** | 국제 OS 표준 | [Open Group POSIX.1-2024 §12.2](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html) | 단축 옵션(`-a`), 옵션 인자 분리, `--` 옵션 종료 구분자, 피연산자 순서, stdin `-` 관례 |
| **02** | **GNU Coding Standards — Command-Line Interfaces** | Unix/Linux 관례 표준 | [GNU CLI Standards](https://www.gnu.org/prep/standards/html_node/Command_002dLine-Interfaces.html) | `--help` · `--version` 장형(long) 옵션, `getopt_long` 스타일 호환, 출력 형식 일관성 |
| **03** | **Command Line Interface Guidelines (`clig.dev`)** | 현대 CLI 설계 가이드 | [clig.dev](https://clig.dev/) | 사람 친화적 도움말·오류 메시지, `stdout`(데이터) vs `stderr`(진단), 인터랙티브 TTY 감지, 안전한 취소(`Ctrl-C`) |
| **04** | **12-Factor CLI Apps** | 현대 CLI 아키텍처 | [12-Factor CLI Apps](https://medium.com/@jdxcode/12-factor-cli-apps-dd3c227a0e46) · [12factor.net](https://12factor.net/) | 빠른 시작, 명료한 서브커맨드 트리, 환경변수·플래그 우선순위, 테이블·JSON 출력 공존, 자동 완성·문서 일관성 |
| **05** | **XDG Base Directory Specification** | 설정·캐시·상태 경로 표준 | [freedesktop XDG Basedir](https://specifications.freedesktop.org/basedir/latest/) | 홈 디렉토리 오염 금지 — 설정(`XDG_CONFIG_HOME`), 데이터(`XDG_DATA_HOME`), 상태(`XDG_STATE_HOME`), 캐시(`XDG_CACHE_HOME`) 분리 |
| **06** | **`NO_COLOR` & `FORCE_COLOR`** | 터미널 ANSI 색상 제어 표준 | [no-color.org](https://no-color.org/) · [force-color.org](https://force-color.org/) | `NO_COLOR`(비어 있지 않은 값) 설정 시 ANSI 이스케이프 출력 금지, 비-TTY 파이프에서 자동 색상 해제 |
| **07** | **BSD `sysexits(3)` (`sysexits.h`)** | 종료 코드(Exit Code) 규약 | [FreeBSD sysexits(3)](https://man.freebsd.org/cgi/man.cgi?query=sysexits) | `0`(성공), `1`(일반 오류), `2`/`64`(인자·사용법 오류), `65`(입력 데이터 오류), `66`(입력 파일 없음), `74`(I/O 오류), `78`(설정 오류) |
| **08** | **RFC 2119 & RFC 8174** | 규범적 요구사항 언어 표준 | [RFC 2119](https://www.rfc-editor.org/info/rfc2119/) · [RFC 8174](https://www.rfc-editor.org/info/rfc8174/) | 대문자 `MUST`, `MUST NOT`, `SHOULD`, `MAY`로 필수 계약과 권고 사항을 모호함 없이 구분 |
| **09** | **SemVer 2.0.0 · Conventional Commits 1.0.0 · Keep a Changelog 1.1.0** | 버전·변경 이력 계약 | [semver.org](https://semver.org/) · [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) · [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) | CLI 하위 호환성(`MAJOR.MINOR.PATCH`), 구조화된 커밋 메시지, 사람·도구가 읽을 수 있는 변경 로그 |
| **10** | **Agent-Ergonomic CLI Spec *(coralstay 자체 확장)*** | 에이전트/자동화 친화 계약 | [02-agent-ergonomic-cli-spec.md](./02-agent-ergonomic-cli-spec.md) | `--json`/NDJSON 고정 스키마, 2단계 `dry-run → --apply`, 비대화형 안전장치, 복구 가능한 구조화 오류, `cli-audit` 기계 검증 |

---

## 2. 표준별 필수 적용 규칙 (`MUST` / `SHOULD`)

### 2.1 인자·옵션 문법 (POSIX.1-2024 §12.2 + GNU CLI Standards)
- **MUST**: 모든 CLI는 `-h` / `--help` 호출 시 **종료 코드 `0`** 으로 사용법과 주요 옵션을 `stdout`에 출력해야 합니다.
- **MUST**: 알 수 없는 옵션이나 잘못된 인자를 받았을 때 **비-0 종료 코드**(`2` 또는 `64`)를 반환하고, 오류 사유와 도움말 안내를 `stderr`에 출력해야 합니다. 처리되지 않은 스택 트레이스(예: Python `Traceback`)를 그대로 노출해서는 안 됩니다(`MUST NOT`).
- **MUST**: `--`를 만나면 그 뒤의 토큰을 옵션이 아니라 위치 인자(예: `-`로 시작하는 파일명)로 처리해야 합니다.
- **SHOULD**: `--version` 호출 시 도구명과 SemVer 버전을 한 줄로 출력하고 종료 코드 `0`으로 종료합니다.

### 2.2 스트림 분리와 색상 (`clig.dev` + `NO_COLOR` / `FORCE_COLOR`)
- **MUST**: 파이프로 연결되는 **본문 데이터(결과 표·JSON·경로 목록)** 는 `stdout`으로, **진행 상태·경고·오류 메시지**는 `stderr`로 엄격히 분리해야 합니다.
- **MUST**: 환경변수 `NO_COLOR`가 비어 있지 않은 문자열로 설정되어 있으면(`NO_COLOR=1` 등), `stdout`과 `stderr` 모두에 ANSI 이스케이프 시퀀스(`\x1b[...`)를 출력해서는 안 됩니다(`MUST NOT`).
- **MUST**: `stdout`이 TTY가 아닐 때(`!isatty(1)`)는 기본적으로 ANSI 색상·스피너·대화형 프롬프트를 꺼야 합니다. 단, 명시적 `--color=always` 또는 `FORCE_COLOR` 설정 시에만 예외를 허용합니다(`MAY`).

### 2.3 종료 코드 계약 (POSIX + BSD `sysexits(3)`)

| 종료 코드 | 상수명 (`sysexits.h`) | 의미 | 사용 시점 |
| :-: | :--- | :--- | :--- |
| **`0`** | `EX_OK` | 정상 성공 | 요청한 작업 또는 검증 통과 |
| **`1`** | *(일반 오류)* | 검증 실패 · 실행 오류 | 린트/감사 규칙 위반, 일반 런타임 실패 |
| **`2`** | *(POSIX/argparse 관례)* | CLI 사용법/인자 오류 | 알 수 없는 플래그, 필수 인자 누락, 잘못된 옵션 조합 |
| **`64`** | `EX_USAGE` | 명령행 사용법 오류 (`sysexits` 채택 시) | `2` 대신 `sysexits(3)` 체계를 택한 도구에서 사용 |
| **`65`** | `EX_DATAERR` | 입력 데이터 형식 오류 | 손상된 YAML/JSON/마크다운 입력 |
| **`66`** | `EX_NOINPUT` | 입력 파일/대상 없음 | 지정한 경로나 실행 파일이 존재하지 않음 |
| **`78`** | `EX_CONFIG` | 설정 오류 | 잘못된 환경변수·설정 파일 스키마 |
| **`130`** | `128 + SIGINT(2)` | 사용자 인터럽트 (`Ctrl-C`) | 시그널 수신 후 임시 파일 정리 뒤 깔끔히 종료 |

### 2.4 설정·캐시·상태 파일 경로 (XDG Base Directory)
- **MUST NOT**: `$HOME` 직하위에 무분별한 숨김 파일(`.mytoolrc`, `.mytool_cache`)을 생성하지 않습니다.
- **SHOULD**: 아래 우선순위대로 설정을 해석합니다:
  1. 명령행 플래그 (최우선)
  2. 도구 전용 환경변수 (예: `MYTOOL_*`)
  3. 프로젝트 로컬 설정 파일 (예: `.source-header.json`, `pyproject.toml`)
  4. XDG 사용자 설정 (`$XDG_CONFIG_HOME/<tool>/`, 기본 `~/.config/<tool>/`)
  5. 내장 기본값 (가장 낮은 우선순위)

### 2.5 하위 호환성과 릴리스 (SemVer 2.0.0 + Conventional Commits)
- **MUST**: 기존 플래그 삭제, `--json` 출력 스키마의 파괴적 변경, 종료 코드 의미 변경은 **MAJOR** 버전 인상(`X.0.0`)으로 명시합니다.
- **SHOULD**: 신규 서브커맨드·선택 옵션·JSON 필드 추가는 하위 호환 **MINOR** 버전(`0.Y.0`)으로 관리합니다.

---

## 3. 자동 감사 도구(`cli-audit`)와의 연결

본 문서의 핵심 블랙박스 계약은 저장소 루트의 [`cli-audit.py`](../../cli-audit.py)가 5개 결정론적 규칙(`CLI-01` ~ `CLI-05`)으로 자동 검증합니다. 상세 에이전트 규격은 [02-agent-ergonomic-cli-spec.md](./02-agent-ergonomic-cli-spec.md)를, 출시 전 수동·자동 점검표는 [cli-contract-checklist-template.md](../../templates/cli-contract-checklist-template.md)를 참고하세요.
