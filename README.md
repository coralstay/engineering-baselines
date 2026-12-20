---
title: engineering-baselines
description: CLI 표준 10선 · Agent-Ergonomic CLI 규격 및 무의존성 품질 게이트 도구(cli-audit · cli-catalog · cli-matrix · mut-audit · arch-fitness)
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-10'
updated_date: '2026-12-20'
---

# engineering-baselines

- **소개**: 사람·파이프·지속적 통합·코딩 에이전트가 함께 쓰는 명령줄 인터페이스 표준 10선과 에이전트 친화 규격을 정본으로 정의하고, 블랙박스 계약 감사기(`cli-audit`)·단일 정본 카탈로그 조회기(`cli-catalog`)·매 턴 실행 매트릭스 기록기(`cli-matrix`)·무의존성 품질 게이트(`arch-fitness.py`·`mut-audit.py`)를 제공하는 저장소입니다.
- **실측 · 특징**: 시스템 Python 3.9 이상 표준 라이브러리 전용, [`catalog/bin-cli-catalog.json`](catalog/bin-cli-catalog.json) 80종(자체 21 · 오픈소스 39 · 내장 20) 등록, 블랙박스 규칙 `CLI-01`~`CLI-09` 및 아키텍처 피트니스 `FF-01`~`FF-08` · 추상 구문 트리 변이 테스트 내장, [`docs/pilot-matrix-sample.md`](docs/pilot-matrix-sample.md) 57턴·1,901회 실측 표본 확보.
- **설치 · CLI**: `~/githubs/bin/cli-audit` · `~/githubs/bin/cli-catalog` · `~/githubs/bin/cli-matrix` (전역 심볼릭 링크) · `./arch-fitness.py` · `./mut-audit.py` (로컬 게이트) · [JSON Schema 계약 (`schemas/`)](schemas/)
- **설계 · 운영 문서**: [상세 아키텍처 · 운영 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md) · [통합 도움말 · 입출력 계약 (`03-unified-help-and-io-spec.md`)](docs/cli-standards/03-unified-help-and-io-spec.md) · [에이전트 규격 · 보안 경계 (`02-agent-ergonomic-cli-spec.md`)](docs/cli-standards/02-agent-ergonomic-cli-spec.md) · [전체 문서 (`docs/`)](docs/)
- **실측 · 근거**: [기계 실측 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [공식 CLI 표준 10선 (`01-canonical-cli-standards.md`)](docs/cli-standards/01-canonical-cli-standards.md) · [실험 1·2 공통 평가 루브릭 (`experiment-rubric.md`)](docs/experiment-rubric.md) · [파일럿 실측 리포트 (`pilot-matrix-sample.md`)](docs/pilot-matrix-sample.md)

---

## 1. 핵심 구조

```mermaid
flowchart LR
    Cat["catalog/bin-cli-catalog.json<br/>단일 정본 명령줄 카탈로그 (80종)"] --> Audit["cli-audit.py<br/>CLI-01~CLI-09 블랙박스 계약 감사"]
    Cat --> Catalog["cli-catalog.py<br/>목록 · 파이프 · 스키마 검증"]
    Cat --> Matrix["cli-matrix.py<br/>매 턴 실행 스냅샷 · 6축 루브릭"]
    Code["저장소 Python 소스 코드"] --> Gates["arch-fitness.py (FF-01~FF-08)<br/>mut-audit.py (추상 구문 트리 변이)"]
```

블랙박스 감사기 `cli-audit`은 아래 9개 계약 규칙을 검증하며, 상세 옵션·설계 결정(`Why · How · Verify · Limit`)·로컬 품질 게이트 사용법은 [`docs/GUIDE.md`](docs/GUIDE.md)에 정리되어 있습니다.

| 규칙 ID | 수준 | 검사 내용 | 근거 문서 · 스키마 |
| :--- | :-: | :--- | :--- |
| **`CLI-01`** | `MUST` | `--help` 호출 시 종료 코드 `0`과 비어 있지 않은 `stdout` 출력(미처리 크래시 0건) | [`01-canonical-cli-standards.md`](docs/cli-standards/01-canonical-cli-standards.md) |
| **`CLI-02`** | `SHOULD` | `--version` 호출 시 종료 코드 `0`과 비어 있지 않은 버전 출력(크래시·시그널 종료는 `MUST FAIL`) | [`01-canonical-cli-standards.md`](docs/cli-standards/01-canonical-cli-standards.md) |
| **`CLI-03`** | `MUST` | `NO_COLOR=1` 환경에서 PTY `--help` 및 미지원 플래그 `stdout`·`stderr` 모두 ECMA-48/C1 이스케이프 `0`건 | [`01-canonical-cli-standards.md`](docs/cli-standards/01-canonical-cli-standards.md) |
| **`CLI-04`** | `MUST` | 알 수 없는 플래그(`--__cli_audit_invalid_flag__`) 전달 시 정상 비-0 종료 코드(126/127/128+N 제외) 및 미처리 크래시 미노출 | [`02-agent-ergonomic-cli-spec.md`](docs/cli-standards/02-agent-ergonomic-cli-spec.md) |
| **`CLI-05`** | `MUST` | 대상 명령이 `PATH` 또는 파일 경로로 해석되며 실행 권한(`X_OK`) 보유 | [`02-agent-ergonomic-cli-spec.md`](docs/cli-standards/02-agent-ergonomic-cli-spec.md) |
| **`CLI-06`** | `MUST` | `--pipe-probe`/`--catalog` 실행 시 `stdout`이 유효한 `RFC 8259 JSON`/`NDJSON` 봉투이며 제어문자 오염 `0`건 | [`02-agent-ergonomic-cli-spec.md`](docs/cli-standards/02-agent-ergonomic-cli-spec.md) |
| **`CLI-07`** | `MUST` | 파이프 출력이 [`cli-envelope.v1.schema.json`](schemas/cli-envelope.v1.schema.json) 또는 [`cli-ndjson-record.v1.schema.json`](schemas/cli-ndjson-record.v1.schema.json) 6필드 스키마에 합치 | [`03-unified-help-and-io-spec.md`](docs/cli-standards/03-unified-help-and-io-spec.md) |
| **`CLI-08`** | `SHOULD` | `--help-contract` 지정 시 표준 6절 도움말(`Usage`·`Examples`·`Options`·`Exit Codes`) 및 장식 배너 `0`건 검증 | [`03-unified-help-and-io-spec.md`](docs/cli-standards/03-unified-help-and-io-spec.md) |
| **`CLI-09`** | `MUST` | `--broken-pipe` 지정 시 닫힌 `stdout` 파이프(`SIGPIPE`)를 `BrokenPipeError` 트레이스백 없이 종료 코드 `141`로 정상 처리 | [`03-unified-help-and-io-spec.md`](docs/cli-standards/03-unified-help-and-io-spec.md) |

---

## 2. 저장소 구조

```text
engineering-baselines/
├── cli-audit.py · cli_audit/         # CLI-01~CLI-09 블랙박스 계약 감사기 (9개 모듈)
├── cli-catalog.py · cli_catalog/     # ~/githubs/bin 카탈로그 조회·검증기 (4개 모듈)
├── cli-matrix.py · cli_matrix/       # 실험 1·2 매 턴 실행 매트릭스·루브릭 채점기 (5개 모듈)
├── arch-fitness.py · mut-audit.py    # 아키텍처 피트니스(FF-01~FF-08) · AST 변이 테스트 진입점
├── quality_gates/ · cli_runtime.py   # 무의존성 품질 게이트 엔진(18개 모듈) · 공유 런타임 가드
├── catalog/                          # bin-cli-catalog.json 단일 정본 (80종)
├── schemas/                          # JSON Schema 2020-12 계약 5종 (envelope·ndjson·error·catalog·snapshot)
├── templates/                        # 신규 CLI 릴리스·계약 점검 체크리스트
├── docs/                             # GUIDE.md · CLI 표준 10선 · 실험 루브릭 · 파일럿 리포트 · docsync 원장
├── experiments/                      # 로컬 격리 파일럿 계측 원시 스냅샷
└── tests/                            # Python 3.9+ 단위 · 속성 기반 · 장애 주입 · 파이프 격리 테스트 스위트
```

---

## 3. 빠른 시작

```bash
# 블랙박스 CLI 계약 감사 및 카탈로그 파이프 합성 검증
cli-audit ./cli-audit.py ./mut-audit.py ./arch-fitness.py --strict --json --jobs 4
cli-catalog verify --strict
cli-catalog list --kind self --json | cli-audit --from-stdin --strict

# 매 턴 실행 매트릭스 채점 · 아키텍처 피트니스 · AST 변이 테스트
cli-matrix capture --record-cmd "cli-catalog list --kind self --json | jq '.summary'" --json
./arch-fitness.py --strict cli-audit.py mut-audit.py arch-fitness.py cli_audit quality_gates
./mut-audit.py cli_audit/rules.py --min-score 85 --workers 4 --json

# 고속 회귀 테스트 및 문서 정합성 검증
python3 -B -m unittest tests/test_cli_matrix.py tests/test_cli_gates_entrypoints.py -v
docsync check . --strict
```

---

## 4. 문서 지도

| 문서 | 경로 | 내용 |
| :--- | :--- | :--- |
| **상세 아키텍처 · 운영 가이드** | [`docs/GUIDE.md`](docs/GUIDE.md) | `Why · How · Verify · Limit` 설계 결정, 모듈 구조, 전체 CLI 옵션·검증 명령, 공식 표준 10선 외부 출처 |
| **공식 CLI 표준 10선 기준서** | [`docs/cli-standards/01-canonical-cli-standards.md`](docs/cli-standards/01-canonical-cli-standards.md) | POSIX·GNU·`clig.dev`·12-Factor·XDG·`NO_COLOR`·`sysexits(3)`·RFC 2119·SemVer `MUST`/`SHOULD` 계약 |
| **에이전트 규격 · 보안 경계** | [`docs/cli-standards/02-agent-ergonomic-cli-spec.md`](docs/cli-standards/02-agent-ergonomic-cli-spec.md) | Agent-Ergonomic CLI 규격(`AE-01`~`AE-09`), 비대화형 안전성, `FF-08` 파이프 전용 통신 격리 |
| **통합 도움말 · 입출력 계약** | [`docs/cli-standards/03-unified-help-and-io-spec.md`](docs/cli-standards/03-unified-help-and-io-spec.md) | 표준 6절 도움말(`CLI-08`), 공통 동사·옵션, `JSON Schema 2020-12` 봉투(`CLI-07`), `SIGPIPE` 규약(`CLI-09`) |
| **실험 1·2 공통 평가 루브릭** | [`docs/experiment-rubric.md`](docs/experiment-rubric.md) | 단일 공통 6대 평가 축(0~3점 행동 앵커), 국제 표준·학술 원전 7종 명세, 반증·채택 기준 |
| **파일럿 실측 리포트** | [`docs/pilot-matrix-sample.md`](docs/pilot-matrix-sample.md) | `cli-matrix` 57턴 · 1,901회 명령 호출 도그푸딩 매트릭스 및 루브릭 채점 표본 |
| **기계 실측 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `docsync` 단일 사실 원장(`facts.v1.json`) 기반 표준 검증 요약 |
| **명령줄 카탈로그 단일 정본** | [`catalog/bin-cli-catalog.json`](catalog/bin-cli-catalog.json) | `~/githubs/bin` 횡단 78종 명령 메타데이터, 파이프 타입, 대표 파이프 조합식 |
| **JSON Schema 계약 디렉터리** | [`schemas/`](schemas/) | `cli-envelope.v1`, `cli-ndjson-record.v1`, `cli-error.v1`, `cli-catalog.v1`, `cli-turn-snapshot.v1` |
| **신규 CLI 점검 체크리스트** | [`templates/cli-contract-checklist-template.md`](templates/cli-contract-checklist-template.md) | 신규 명령줄 도구 배포 및 `~/githubs/bin/` 등록 전 계약 점검표 |
| **전체 문서 디렉터리** | [`docs/`](docs/) | 상세 가이드, CLI 표준 3부작, 실험 루브릭, 파일럿 리포트, `docsync` 산출물 |

---

## 5. 적용 경계 및 라이선스

- **검증 경계**: `cli-audit`은 부작용 없는 읽기 전용 프로브(`--help`, `--version`, 미지원 플래그, `--pipe-probe`, `--broken-pipe`)만 호출하므로 쓰기 서브커맨드의 `--dry-run`·멱등성·도메인 출력 정확성은 각 도구 자체 테스트로 검증해야 합니다. `mut-audit.py`와 `arch-fitness.py`는 저장소 로컬 진입점이며 정적 추상 구문 트리 범위 밖의 동적 임포트는 별도 격리 테스트 대상입니다.
- **분리 관리 저장소**: 3대 공학 표준 원서(`SWEBOK V4.0a` · `PMBOK 8th` · `ISO 29119` · `ISTQB` · `IEEE 1012` · `OWASP ASVS v5.0.0`)는 [`coralstay/engineering-standards`](https://github.com/coralstay/engineering-standards)에서, 요구사항 공학 표준(`ISO/IEC/IEEE 29148` · `EARS` · `RTM`)과 `req-lint`는 [`coralstay/requirements-engineering`](https://github.com/coralstay/requirements-engineering)에서 관리합니다.
- **라이선스**: 본 저장소는 `AGPL-3.0-only` 라이선스를 따릅니다([`LICENSE`](LICENSE)).
