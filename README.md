---
title: engineering-baselines
description: CLI 표준 10선 · Agent-Ergonomic CLI 규격 및 결정론적 블랙박스 CLI 계약 감사 도구(cli-audit)
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# engineering-baselines

사람·파이프·CI·AI 코딩 에이전트가 함께 쓰는 **CLI 표준 10선**과 **Agent-Ergonomic CLI 규격**을 정리하고, 실제 CLI 실행 파일의 블랙박스 계약을 기계적으로 감사하는 무의존성 Python CLI(**`cli-audit`**)를 관리하는 저장소입니다.

> **3대 공학 표준 원서 저장소 분리 안내**
> - **`SWEBOK® Guide V4.0a` · `PMBOK® Guide 8th Edition` · `Software Testing` 국제 표준(`ISO 29119` · `ISTQB CTFL v4.0.1 / CT-AI v2.0` · `IEEE 1012-2024` · `OWASP ASVS v5.0.0`)** 원서와 기준서는 전용 저장소 **[`coralstay/engineering-standards`](https://github.com/coralstay/engineering-standards)** 로 분리 관리합니다.
> - 요구사항 공학 표준(`ISO/IEC/IEEE 29148` · `EARS` · `RTM`)과 `req-lint`는 **[`coralstay/requirements-engineering`](https://github.com/coralstay/requirements-engineering)** 에서 관리합니다.

---

## 1. 설계 결정 (`Why · How · Verify · Limit`)

| 항목 | 내용 |
| :--- | :--- |
| **1. 왜 필요한가 (`Why`)** | 워크스페이스(`~/githubs/bin/*`, 57종)에 자체 CLI 도구가 늘어나면서 `--help`, `--version`, `NO_COLOR`, 비-TTY 안전성, 오류 종료 코드, `--json` 출력 같은 기본 인터페이스 계약이 도구마다 어긋나는 드리프트가 발생합니다. 업계 표준 10선과 자동 블랙박스 감사기로 CLI 품질 바닥선을 고정합니다. |
| **2. 어떻게 동작하는가 (`How`)** | ① **CLI 표준 규격서 (`docs/cli-standards/`, `templates/`)**: POSIX.1-2024 §12.2 · GNU CLI · `clig.dev` · 12-Factor CLI · XDG · `NO_COLOR`/`FORCE_COLOR` · BSD `sysexits(3)` · RFC 2119/8174 · SemVer/Conventional Commits · Agent-Ergonomic CLI 규격(`AE-01~AE-08`)과 배포 전 체크리스트를 정의합니다.<br>② **실행 감사기 (`cli-audit.py`)**: 시스템 Python 3.9 표준 라이브러리만으로 대상 CLI를 비대화형(`stdin=DEVNULL`) 블랙박스 실행해 `CLI-01 ~ CLI-05`를 판정하고 사람용 표 또는 `--json` 리포트를 출력합니다. |
| **3. 무엇으로 확인하는가 (`Verify`)** | • `/usr/bin/python3 -m py_compile cli-audit.py tests/test_cli_audit.py` (Python 3.9 호환)<br>• `/usr/bin/python3 -m unittest discover -s tests -v` (`11/11` 통과)<br>• `ruff check cli-audit.py tests/test_cli_audit.py` & `source-header lint --strict .` (`0건`)<br>• 전 공식 참조 URL 라이브 HTTP 검증(`BROKEN=0`) 및 `cli-audit cli-audit --strict` 자기 감사 통과 |
| **4. 적용 경계 및 한계 (`Limit`)** | • `cli-audit`은 부작용 없는 읽기 전용 프로브(`--help`, `--version`, 미지원 플래그)만 호출합니다. 쓰기 서브커맨드의 `--dry-run`·멱등성·도메인 출력 정확성은 각 도구 자체 테스트 책임입니다. |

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
- [docs/cli-standards/02-agent-ergonomic-cli-spec.md](docs/cli-standards/02-agent-ergonomic-cli-spec.md) — AI 코딩 에이전트 친화 CLI 규격 (`AE-01` ~ `AE-08`)
- [templates/cli-contract-checklist-template.md](templates/cli-contract-checklist-template.md) — 신규 CLI 배포 전 계약 점검 체크리스트

---

## 3. `cli-audit` 사용법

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

## 4. 검증 및 테스트

```bash
/usr/bin/python3 -m py_compile cli-audit.py tests/test_cli_audit.py
/usr/bin/python3 -m unittest discover -s tests -v
ruff check cli-audit.py tests/test_cli_audit.py
source-header lint --strict .
```
