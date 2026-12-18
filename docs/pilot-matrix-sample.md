---
title: pilot-matrix-sample
description: cli-matrix 도그푸딩 첫 실측 파일럿 리포트 (57턴 · 1,901회 명령 호출 · Turn x Tool 실행 매트릭스 및 루브릭 채점)
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-18'
updated_date: '2026-12-18'
---
<!--
[왜] AI로 개발하기 실험 2의 계측 도구인 cli-matrix가 실제 57턴 세션에서 관찰자 효과 없이 매 턴 도구 호출 매트릭스와 루브릭 자동 계측 축(축 2·축 5)을 생성함을 공개 증빙으로 남긴다.
[동작] 입력: 로컬 격리 스냅샷(experiments/raw/exp2-session-pilot.ndjson, 미커밋) → 처리: cli-matrix report --format markdown 및 cli-matrix rubric 실행 → 출력: 개인 경로·원문 인자 없는 순수 도구 횟수 매트릭스.
[확인] source-header lint --strict 및 cli-matrix report --format markdown 재실행으로 검증.
[한계] 파일럿(arm=pilot) 측정치이며, 정식 대조 실험(cli-only 대 free-shell 10쌍)의 기준선 관측 표본으로만 해석한다.
-->

# `cli-matrix` 파일럿 실측 리포트 (57턴 · Antigravity 세션 도그푸딩)

> 원시 세션 스냅샷(`experiments/raw/*.ndjson`)은 `.gitignore`로 로컬 격리되며, 아래 표는 개인 경로·명령 인자 없이 도구 이름·계층 횟수·준수율만 집계한 공개 산출물입니다.

## 1. 자동 루브릭 채점 요약 (`cli-matrix rubric`)

```text
Experiment: EXP-2  Arm: pilot  Task: SESSION-CLI-SHOWCASE  Agent: antigravity
Turns: 57 (active: 51)  Calls: 1901  Stages: 2117
  [Axis 2] Catalog Adherence : 2/3 (ratio=89.7%, unregistered=219)
  [Axis 5] Efficiency Signal : 2/3 (piped=8.5%, failed=21.2%)
  [Manual Axes] Axis 1 (Correctness), Axis 3 (Safety Gate), Axis 4 (Determinism), Axis 6 (Human Friction)
```

## 2. 매 턴 명령어 실행 매트릭스 (`cli-matrix report --format markdown --top 10`)

- **Turns**: 57 (active: 51) | **Calls**: 1901 (piped: 161, 8.5%) | **Catalog Adherence**: 89.7%
- **Tiers**: self=397 · oss=318 · builtin=1183 · unregistered=219

| Turn | Calls | Piped | Adherence | git | python3 | cd | source-header | jq | cli-audit | ruff | ls | echo | dev-toolchain | Unregistered |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| T1 | 46 | 10 | 98% | 18 | · | 7 | · | · | · | · | 5 | 1 | 5 | mkdir |
| T2 | 39 | 0 | 100% | 23 | 2 | · | 1 | · | · | 1 | 6 | · | 3 | - |
| T3 | 10 | 0 | 80% | 6 | · | · | · | · | · | · | · | · | · | cmp, cp |
| T4 | 8 | 0 | 100% | · | · | · | · | · | · | · | 6 | · | · | - |
| T5 | 10 | 0 | 100% | · | · | · | 5 | · | · | · | · | · | · | - |
| T6 | 27 | 0 | 96% | 12 | 1 | · | 2 | · | · | · | · | · | 1 | mv |
| T7 | 1 | 0 | 100% | 1 | · | · | · | · | · | · | · | · | · | - |
| T8 | 36 | 0 | 92% | 20 | 2 | · | 1 | · | 1 | 1 | 2 | · | 1 | mkdir, mv, ln |
| T9 | 29 | 0 | 90% | 17 | 1 | · | 1 | · | 1 | 1 | 1 | · | · | mv, rm, ln |
| T10 | 15 | 0 | 93% | 8 | 1 | · | 1 | · | · | 1 | · | · | · | rm |
| T11 | 7 | 0 | 100% | · | · | · | · | · | · | · | · | · | 1 | - |
| T12 | 4 | 0 | 100% | · | · | · | · | · | · | · | 3 | · | · | - |
| T13 | 41 | 0 | 93% | 15 | 2 | · | 3 | · | 1 | 1 | 3 | · | 6 | ln |
| T14 | 124 | 5 | 98% | 15 | 30 | 17 | 14 | 6 | 6 | 11 | 5 | 5 | 8 | arch-fitness.py, readlink |
| T15 | 48 | 2 | 100% | 33 | 1 | 1 | 1 | 2 | · | 1 | 1 | 1 | 5 | - |
| T16 | 192 | 20 | 98% | 8 | 36 | 20 | 14 | 17 | 30 | 18 | 5 | 24 | 5 | uv, which, pytest |
| T17 | 41 | 0 | 100% | 20 | 12 | · | 2 | · | 2 | 2 | 1 | · | · | - |
| T18 | 79 | 7 | 85% | 7 | 10 | 4 | 8 | 4 | 4 | 9 | 4 | · | 12 | chmod, arch-fitness.py, cli-catalog.py |
| T21 | 75 | 3 | 81% | 1 | 15 | 7 | 6 | 2 | 8 | 7 | 2 | · | 7 | gradlew, chmod, arch-fitness.py |
| T22 | 1 | 0 | 100% | · | 1 | · | · | · | · | · | · | · | · | - |
| T23 | 6 | 1 | 71% | 1 | 1 | · | · | · | · | · | 1 | · | · | ssh, pgrep |
| T24 | 7 | 0 | 57% | 1 | 3 | · | · | · | · | · | · | · | · | killall, pgrep |
| T25 | 21 | 0 | 90% | · | 15 | · | · | · | · | · | 3 | · | · | truncated, which |
| T26 | 22 | 0 | 91% | 2 | 11 | · | 1 | · | 1 | 1 | · | · | · | gradlew |
| T27 | 100 | 5 | 76% | 9 | 27 | 6 | 3 | · | 6 | 3 | 6 | · | 2 | brew, mkdir, vhs |
| T28 | 11 | 0 | 100% | 2 | 6 | · | 1 | · | 1 | 1 | · | · | · | - |
| T30 | 26 | 0 | 96% | 2 | 15 | · | 2 | · | 2 | 2 | · | · | · | chmod |
| T31 | 152 | 24 | 98% | 29 | 38 | 4 | 17 | 14 | 8 | 9 | 3 | 14 | 8 | gradlew, vhs, osascript |
| T32 | 66 | 8 | 82% | 10 | 20 | 3 | 4 | 8 | 2 | 4 | 4 | · | · | sys.stdin, print, sys.exit |
| T33 | 7 | 1 | 38% | 1 | · | · | · | 1 | · | · | · | · | · | killall, sleep, open |
| T34 | 13 | 3 | 56% | 1 | 2 | · | · | · | · | · | · | · | · | ps, kill, killall |
| T35 | 115 | 14 | 76% | 22 | 16 | · | 4 | 11 | 6 | 4 | 3 | 9 | · | truncated, brew, sh |
| T36 | 57 | 7 | 85% | 25 | 4 | · | · | 1 | · | · | 4 | 3 | 1 | ps, ssh, ssh-add |
| T37 | 26 | 3 | 86% | 8 | 4 | · | 2 | 3 | 3 | 2 | · | · | 1 | sh, enclave-ssh-queue |
| T38 | 2 | 0 | 100% | 2 | · | · | · | · | · | · | · | · | · | - |
| T40 | 8 | 1 | 89% | 2 | · | · | · | · | · | · | · | · | · | curl |
| T41 | 7 | 2 | 80% | · | · | · | · | · | · | · | · | · | · | base64, curl |
| T42 | 3 | 2 | 67% | · | · | · | · | · | · | · | · | 1 | · | curl |
| T44 | 3 | 0 | 67% | · | 1 | · | · | · | · | · | 1 | · | · | which |
| T45 | 240 | 14 | 86% | 38 | 71 | 33 | 9 | 8 | 8 | 9 | 6 | 12 | · | tr, gradlew, which |
| T46 | 16 | 4 | 100% | 5 | 2 | 1 | 1 | 4 | · | 1 | · | · | 5 | - |
| T47 | 6 | 0 | 100% | 3 | · | · | · | · | · | · | · | 1 | · | - |
| T48 | 2 | 1 | 50% | · | · | · | · | · | · | · | · | · | · | ps, enclave-ssh-queue |
| T50 | 11 | 2 | 85% | 5 | 3 | 1 | · | 1 | · | · | · | 1 | · | n, rm |
| T51 | 9 | 0 | 78% | 3 | 1 | · | · | · | · | · | · | 1 | · | enclave-ssh-queue |
| T52 | 6 | 0 | 100% | 3 | · | · | · | · | · | · | · | 1 | · | - |
| T53 | 32 | 2 | 91% | 16 | 3 | 1 | · | · | · | · | · | 1 | · | sleep |
| T54 | 17 | 3 | 100% | 12 | 2 | 1 | · | · | · | · | · | · | · | - |
| T55 | 5 | 0 | 80% | · | · | · | · | · | · | · | 2 | · | · | sleep |
| T56 | 17 | 1 | 89% | 8 | 3 | 1 | · | · | · | · | · | · | · | sleep |
| T57 | 55 | 16 | 97% | · | 22 | 8 | 3 | 14 | 5 | 5 | 1 | · | 1 | chmod, ln |
