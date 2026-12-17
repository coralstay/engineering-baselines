# ---
# title: cli-audit-models
# description: cli-audit 도메인 불변 값 객체(Value Object · FrozenEnv) 및 PEP 544 포트 계약 3종(ExecutableResolver · CancellationToken · ProcessProber)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-17'
# ---
# [왜] 기존 cli-audit.py의 날것 tuple/dict/str(Primitive Obsession)과 가변 list[CheckResult]·dict[base_env]로 인한
#   판정 모순, 해시 불가, I/O 하드결합 및 getattr 취소 우회를 해소하기 위해 리프 도메인 모델과 포트를 분리한다.
#   참고 도서: 리팩터링 2판(Replace Primitive with Object · Introduce Parameter Object · Change Reference to Value),
#   오브젝트(역할·책임·값 객체 불변성), 도메인 주도 개발 시작하기(밸류 타입), Fluent Python(Ch.5/13 Protocol),
#   클린 소프트웨어(DIP · ISP · ADP), 만들면서 배우는 클린아키텍처(Ports & Adapters).
#   참고 표준: PEP 544 (https://peps.python.org/pep-0544/), RFC 2119/8174 (https://www.rfc-editor.org/info/rfc2119/),
#   POSIX.1-2024 §12.2 (https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html),
#   ISO/IEC 25010:2023 Maintainability — Modularity & Modifiability.
# [동작] 입력: 규칙 평가·프로브 요청·리포트 집계에 필요한 원시 필드 →
#   처리: 불변 frozen dataclass·FrozenEnv 해시 가능 매핑·str Enum으로 도메인 불변식(checks/probe_arguments 튜플 강제,
#   exit_code/returncode 양립)을 고정하고 3개 PEP 544 Protocol 포트(ExecutableResolver, CancellationToken, ProcessProber)를 선언 →
#   출력: 순수 도메인 값 객체 및 프로토콜 계약(공유 커널 cli_runtime.CancellationToken 외 내부 의존성 0건)
# [확인] tests/test_cli_audit.py, tests/test_cli_audit_properties.py, tests/test_cli_audit_core.py,
#   `arch-fitness.py --strict` 자기 검증(<=65L · <=7 params · <=3 nesting · 순환 import 0건) 통과.
# [한계] Python 3.9 호환성을 위해 `StrEnum`(3.11+) 대신 `(str, Enum)`을 사용하며, 런타임 타입 검사는 경계 어댑터에 위임한다.

"""Immutable domain value objects and PEP 544 driven ports for cli_audit."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from cli_runtime import CancellationToken

CLI_AUDIT_VERSION = "0.2.0"
SCHEMA_VERSION = 1
DEFAULT_PROBE_TIMEOUT_SECONDS = 5.0
MAX_PROBE_TIMEOUT_SECONDS = 3600.0
DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024
MAX_CONCURRENT_JOBS = 32
PROBE_UNKNOWN_FLAG = "--__cli_audit_invalid_flag__"


class RuleLevel(str, Enum):
    """RFC 2119 requirement level for a CLI contract rule."""

    MUST = "MUST"
    SHOULD = "SHOULD"


class CheckStatus(str, Enum):
    """Deterministic outcome status for a single contract rule check."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIP = "SKIP"


class Verdict(str, Enum):
    """Aggregated verdict across checks or target reports."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


class ColorPreference(str, Enum):
    """Explicit CLI color mode overriding environment auto-detection."""

    AUTO = "auto"
    ALWAYS = "always"
    NEVER = "never"


class FrozenEnv(Mapping[str, str]):
    """Truly immutable, deterministic, hashable environment mapping value object."""

    __slots__ = ("_data", "_items_tuple")

    def __init__(self, entries: Mapping[str, str]) -> None:
        sorted_items = tuple(sorted((str(key), str(value)) for key, value in entries.items()))
        self._items_tuple = sorted_items
        self._data = dict(sorted_items)

    def __getitem__(self, key: str) -> str:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __hash__(self) -> int:
        return hash(self._items_tuple)

    def __repr__(self) -> str:
        return f"FrozenEnv({self._data!r})"


@dataclass(frozen=True)
class ResolvedExecutable:  # ---- 1
    """Separate symlink-preserving invocation path from canonical realpath per POSIX execvp(3)."""

    invocation_path: str | None
    canonical_path: str | None
    error: str | None = None

    @property
    def is_executable(self) -> bool:
        """Return True when both paths resolved without error."""
        return (
            self.invocation_path is not None
            and self.canonical_path is not None
            and self.error is None
        )


@dataclass(frozen=True)
class ProbeRequest:  # ---- 2
    """Immutable, hashable parameter object encapsulating a single non-interactive CLI probe."""

    executable: str
    probe_arguments: tuple[str, ...]
    timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS
    disable_color: bool = False
    use_pty: bool = False
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    base_env: Mapping[str, str] | None = None
    close_stdout: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.probe_arguments, tuple):
            object.__setattr__(self, "probe_arguments", tuple(self.probe_arguments))
        if self.base_env is not None and not isinstance(self.base_env, FrozenEnv):
            object.__setattr__(self, "base_env", FrozenEnv(self.base_env))


@dataclass(frozen=True)
class ProbeOutcome:
    """Bounded result captured from executing a target CLI subprocess."""

    exit_code: int | None
    stdout: str
    stderr: str
    error: str | None = None
    truncated: bool = False
    raw_escape_count: int = 0
    streamed_crash_detected: bool = False


@dataclass(frozen=True, init=False)
class CheckResult:  # ---- 3
    """Immutable result of evaluating one CLI contract rule."""

    rule_id: str
    level: str
    status: str
    detail: str
    exit_code: int | None = None
    remediation_hint: str | None = None

    def __init__(
        self,
        rule_id: str,
        level: str,
        status: str,
        detail: str,
        exit_code: int | None = None,
        *,
        remediation_hint: str | None = None,
        returncode: int | None = None,
    ) -> None:
        resolved_exit_code = exit_code if exit_code is not None else returncode
        object.__setattr__(self, "rule_id", rule_id)
        object.__setattr__(self, "level", level)
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "detail", detail)
        object.__setattr__(self, "exit_code", resolved_exit_code)
        object.__setattr__(self, "remediation_hint", remediation_hint)

    @property
    def returncode(self) -> int | None:
        """Return exit_code via backward-compatible alias for legacy callers."""
        return self.exit_code


@dataclass(frozen=True)
class TargetReport:
    """Truly immutable, hashable audit report for a single target CLI."""

    target: str
    resolved_path: str | None
    verdict: str
    checks: tuple[CheckResult, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.checks, tuple):
            object.__setattr__(self, "checks", tuple(self.checks))


@dataclass(frozen=True)
class AuditSummary:
    """Dedicated summary value object separating target count from check statuses."""

    targets: int
    passed: int
    warn: int
    fail: int
    skip: int

    def to_dict(self) -> dict[str, int]:
        """Serialize summary counters into the schema v1 JSON dictionary."""
        return {
            "targets": self.targets,
            "pass": self.passed,
            "warn": self.warn,
            "fail": self.fail,
            "skip": self.skip,
        }


@dataclass(frozen=True)
class AuditConfig:
    """Configuration parameter object for ContractAuditor batch execution."""

    timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS
    strict: bool = False
    jobs: int = 1
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    use_pty_for_no_color: bool = True
    pipe_probe_args: tuple[str, ...] = ()
    check_help_contract: bool = False
    check_broken_pipe: bool = False
    target_pipe_probes: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class AuditReport:
    """Top-level typed audit report replacing untyped payload dictionaries."""

    schema_version: int
    tool: str
    version: str
    strict: bool
    verdict: str
    summary: AuditSummary
    results: tuple[TargetReport, ...]


class ExecutableResolver(Protocol):  # ---- 4
    """Driven port for resolving a CLI command name or filesystem path."""

    def resolve(
        self,
        target: str,
        env: Mapping[str, str] | None = None,
    ) -> ResolvedExecutable:
        """Resolve a command name or explicit path into a ResolvedExecutable."""
        ...


class ProcessProber(Protocol):
    """Driven port for executing a bounded, cancellable non-interactive CLI probe."""

    def probe(
        self,
        request: ProbeRequest,
        cancel_event: CancellationToken | None = None,
    ) -> ProbeOutcome:
        """Execute a bounded subprocess probe honoring timeout and cancellation."""
        ...


# ======== 노트 ========
# 1 심볼릭 링크 argv[0] 계약 보존
#   설명: POSIX execvp(3) 규약에 따라 다중 호출 바이너리(busybox/shim)의 invocation_path와 canonical_path를 분리 보존한다.
#   관련: POSIX.1-2024 execvp(3), Efficient Linux at the Command Line, 리팩터링 2판(Replace Primitive with Object)
#   개념: 값 객체 · 심볼릭 링크 호출 계약
# 2 불변 해시 가능 파라미터 객체
#   설명: probe_arguments를 튜플로, base_env를 FrozenEnv로 정규화해 ProbeRequest의 완전 불변성과 해시 불변식을 보장한다.
#   관련: 리팩터링 2판(Introduce Parameter Object · Change Reference to Value), 도메인 주도 개발 시작하기
#   개념: 불변 값 객체 · 해시 일관성
# 3 exit_code 도메인 명칭 및 returncode 하위 호환
#   설명: 일관된 도메인 명칭(exit_code)을 채택하되 기존 호출부의 returncode 키워드·프로퍼티 계약을 무파괴 유지한다.
#   관련: Code Complete 2 Ch.11, cli_audit/render.py
#   개념: 하위 호환성 · 도메인 명칭 일관성
# 4 PEP 544 Protocol 포트 경계
#   설명: ExecutableResolver · CancellationToken · ProcessProber 3종 프로토콜로 리플렉션 없는 취소와 I/O 역전을 보장한다.
#   관련: PEP 544 (https://peps.python.org/pep-0544/), 만들면서 배우는 클린아키텍처(Ports & Adapters), 클린 소프트웨어(DIP · ISP)
#   개념: 구조적 서브타이핑 · 의존성 역전
