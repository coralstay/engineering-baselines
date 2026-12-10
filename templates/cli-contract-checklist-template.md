---
title: cli-contract-checklist-template
description: 신규 CLI 도구 출시·bin/ 연결 전 점검하는 표준 계약 체크리스트 템플릿
authors: [coralstay]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-10'
---

# CLI 릴리스·계약 점검 체크리스트

> **적용 대상**: `~/githubs/bin/`에 연결하거나 공개 저장소로 배포하는 모든 CLI 도구
> **기준 문서**: [01-canonical-cli-standards.md](../docs/cli-standards/01-canonical-cli-standards.md) · [02-agent-ergonomic-cli-spec.md](../docs/cli-standards/02-agent-ergonomic-cli-spec.md)

## 메타정보

- **CLI 명령명**: `<tool-name>`
- **원본 경로**: `<repo-path>/<entrypoint>.py`
- **버전 (SemVer)**: `0.1.0`
- **점검일 / 점검자**: `YYYY-MM-DD` / `<agent-or-human>`

---

## 1. 자동 블랙박스 감사 (`cli-audit`)

```bash
cli-audit <tool-name> --strict
cli-audit <tool-name> --json
```

- [ ] **`CLI-01` (`MUST`)**: `--help`가 종료 코드 `0`과 비어 있지 않은 사용법을 `stdout`으로 출력한다.
- [ ] **`CLI-02` (`SHOULD`)**: `--version`이 종료 코드 `0`과 버전 문자열을 출력한다.
- [ ] **`CLI-03` (`MUST`)**: `NO_COLOR=1` 환경에서 `stdout`·`stderr` 모두 ANSI 이스케이프(`\x1b[`)가 `0`건이다.
- [ ] **`CLI-04` (`MUST`)**: 알 수 없는 플래그 입력 시 비-0 종료 코드(`2` 또는 `64`)로 종료하며 처리되지 않은 `Traceback`을 노출하지 않는다.
- [ ] **`CLI-05` (`MUST`)**: `PATH` 또는 실행 경로로 해석되고 실행 권한(`chmod +x`)이 부여되어 있다.

---

## 2. 표준 인터페이스 & 스트림 규약 (`POSIX` · `clig.dev` · `XDG`)

- [ ] **스트림 분리 (`MUST`)**: 결과 데이터는 `stdout`, 경고·오류·진행 로그는 `stderr`로 분리되어 있다.
- [ ] **비-TTY 파이프 안전성 (`MUST`)**: `stdin`/`stdout`이 TTY가 아닐 때 프롬프트 대기·스피너·페이저·색상이 꺼진다.
- [ ] **`--` 구분자 (`MUST`)**: `--` 이후 토큰이 위치 인자로 처리된다.
- [ ] **XDG 경로 준수 (`SHOULD`)**: 설정/캐시/상태 파일이 `$HOME` 루트를 오염시키지 않고 XDG 규약 또는 프로젝트 설정 경로를 따른다.
- [ ] **종료 코드 일관성 (`MUST`)**: `0`(성공), `1`(검증/실행 실패), `2`/`64`(인자 오류)가 문서와 실제 코드에서 일치한다.

---

## 3. Agent-Ergonomic 계약 (`AE-01` ~ `AE-08`)

- [ ] **기계 판독 출력 (`SHOULD`)**: 조회·감사 계열 서브커맨드가 `--json`을 지원하고, `stdout`에 순수 JSON만 출력한다.
- [ ] **2단계 부작용 통제 (`SHOULD`)**: 쓰기/삭제/원격 변경 명령이 `--dry-run` 또는 `plan → --apply`를 지원한다.
- [ ] **결정론적 출력 (`MUST`)**: 동일 입력에 대해 출력 순서와 포맷이 항상 동일하다.
- [ ] **실행 가능한 오류 메시지 (`SHOULD`)**: 실패 시 원인·대상·복구 방법(Next Action)이 `stderr`에 표시된다.
- [ ] **타임아웃·시그널 안전성 (`SHOULD`)**: 외부 명령/네트워크 호출에 타임아웃 상한이 있고 `Ctrl-C` 시 잔여 임시 파일을 정리한다.

---

## 4. `coralstay` 워크스페이스 통합 게이트

- [ ] **`sh` / `py` 경계**: 진입 스크립트 예외가 아닌 실행 파일은 시스템 Python 3.9 표준 라이브러리 기반 `.py`로 작성되었다.
- [ ] **코드 품질**: `python3 -m py_compile`, 단위 테스트(`unittest`/`pytest`), `ruff check`, `source-header lint --strict` 전수 통과.
- [ ] **워크스페이스 등록**: `~/githubs/bin/<tool>` · `~/.local/bin/<tool>` 심볼릭 링크 생성 및 `dev-toolchain/workspace/links.tsv` 동기화 완료.
