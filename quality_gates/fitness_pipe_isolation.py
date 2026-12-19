# ---
# title: quality-gates-fitness-pipe-isolation
# description: AE-09 명령줄 도구 간 파이프 전용 통신 제약(FF-08) 정적 추상 구문 트리(AST) 검사기
# authors: [coralstay, ai-antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-17'
# updated_date: '2026-12-19'
# ---
# [왜] 명령줄 도구들이 타 저장소 내부 파이썬 패키지를 직접 임포트하거나 소켓·로컬 HTTP 서버·공유 메모리로
#   우회 통신하면 언어 경계(Python/Java/Swift)와 저장소 소유권 격리(decision-25)가 붕괴한다.
#   Neal Ford *Building Evolutionary Architectures*(자동 적합성 함수), *소프트웨어 아키텍처 The Hard Parts*(결합도 통제),
#   docs/cli-standards/02-agent-ergonomic-cli-spec.md(AE-09)에 따라 파이프 전용 통신 불변식(FF-08)을 AST로 강제한다.
# [동작] 입력: 파싱된 ParsedModule 목록, 저장소 루트, FitnessThresholds →
#   처리: ① 자기 저장소 소유 패키지 집합 자동 도출 후 타 CLI 내부 패키지 임포트 검출,
#   ② 금지된 비-파이프 IPC 모듈(socket/socketserver/http.server/xmlrpc/multiprocessing 공유메모리·매니저·커넥션) 임포트 검출,
#   ③ 상위 경로('../') 문자열 리터럴 기반 importlib 동적 스크립트 로드 검출 →
#   출력: FF-08 MUST 위반 목록(list[FitnessViolation])
# [확인] tests/test_pipe_communication_constraints.py, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] 동적 문자열 조합(변수 합성)으로 우회하는 importlib 호출이나 런타임 몽키패칭은 정적 AST 범위 밖이다.

"""Static AST evaluator for FF-08 (AE-09 CLI-to-CLI pipe-only communication constraint)."""

from __future__ import annotations

import ast
from collections.abc import Iterable, Sequence
from pathlib import Path

from quality_gates.fitness_models import (
    FitnessThresholds,
    FitnessViolation,
    ParsedModule,
    make_violation,
)

KNOWN_CLI_INTERNAL_PACKAGES: frozenset[str] = frozenset(
    {
        "ckpt_core",
        "cli_audit",
        "docsync_core",
        "doctree",
        "kray",
        "quality_gates",
        "reqlint",
        "source_header_core",
        "toolchain",
    }
)

FORBIDDEN_NON_PIPE_IPC_MODULES: frozenset[str] = frozenset(
    {
        "http.server",
        "multiprocessing.connection",
        "multiprocessing.managers",
        "multiprocessing.shared_memory",
        "socket",
        "socketserver",
        "xmlrpc",
    }
)


def _collect_direct_packages(base_dir: Path) -> set[str]:
    if not base_dir.is_dir():
        return set()
    return {
        entry.name
        for entry in base_dir.iterdir()
        if entry.is_dir() and (entry / "__init__.py").is_file()
    }


def _collect_module_package_names(resolved_root: Path, module: ParsedModule) -> set[str]:
    names: set[str] = {module.module_name.split(".", 1)[0]}
    relative_parent = Path(module.relative_path).parent
    if module.is_package and relative_parent.name:
        names.add(relative_parent.name)
    current = (resolved_root / relative_parent).resolve()
    while current != resolved_root and resolved_root in current.parents:
        if (current / "__init__.py").is_file():
            names.add(current.name)
        current = current.parent
    return names


def discover_own_packages(repo_root: Path, parsed_modules: Sequence[ParsedModule]) -> frozenset[str]:
    """Identify top-level package names owned by the current repository."""
    owned: set[str] = set()
    resolved_root = repo_root.resolve()
    for module in parsed_modules:
        owned.update(_collect_module_package_names(resolved_root, module))
    for base_dir in (resolved_root, resolved_root / "scripts", resolved_root / "src"):
        owned.update(_collect_direct_packages(base_dir))
    return frozenset(owned)


def _iter_import_from_targets(node: ast.ImportFrom) -> Iterable[tuple[int, str]]:
    if node.level != 0 or not node.module:
        return
    yield node.lineno, node.module
    for alias in node.names:
        if alias.name != "*":
            yield node.lineno, f"{node.module}.{alias.name}"


def _iter_imported_modules(tree: ast.Module) -> Iterable[tuple[int, str]]:
    """Yield `(line_number, imported_module_name)` for every import statement in tree."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield from _iter_import_from_targets(node)


def _matches_forbidden_ipc(module_name: str) -> str | None:
    for forbidden in FORBIDDEN_NON_PIPE_IPC_MODULES:
        if module_name == forbidden or module_name.startswith(forbidden + "."):
            return forbidden
    return None


def _check_cross_repo_dynamic_loads(module: ParsedModule) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    for node in ast.walk(module.tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
        if func_name != "spec_from_file_location":
            continue
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and ("../" in arg.value or "..\\" in arg.value):
                violations.append(
                    make_violation(
                        "FF-08",
                        "MUST",
                        module.relative_path,
                        func_name,
                        node.lineno,
                        (1, 0),
                        "Cross-repository dynamic script import violates AE-09; invoke peer CLI via stdin/stdout pipe.",
                    )
                )
    return violations


def _is_test_module(module: ParsedModule) -> bool:
    path_parts = Path(module.relative_path).parts
    return "tests" in path_parts or Path(module.relative_path).name.startswith("test_")


def _evaluate_module_imports(
    module: ParsedModule,
    peer_packages: frozenset[str],
    check_ipc: bool,
) -> list[FitnessViolation]:
    violations: list[FitnessViolation] = []
    seen_keys: set[tuple[int, str]] = set()
    for line_number, imported_name in _iter_imported_modules(module.tree):
        top_name = imported_name.split(".", 1)[0]
        if top_name in peer_packages and (line_number, top_name) not in seen_keys:
            seen_keys.add((line_number, top_name))
            violations.append(
                make_violation(
                    "FF-08",
                    "MUST",
                    module.relative_path,
                    top_name,
                    line_number,
                    (1, 0),
                    f"Cross-CLI internal package import '{top_name}' violates AE-09; communicate only via CLI pipes.",
                )
            )
        if not check_ipc:
            continue
        forbidden_ipc = _matches_forbidden_ipc(imported_name)
        if forbidden_ipc is not None and (line_number, forbidden_ipc) not in seen_keys:
            seen_keys.add((line_number, forbidden_ipc))
            violations.append(
                make_violation(
                    "FF-08",
                    "MUST",
                    module.relative_path,
                    forbidden_ipc,
                    line_number,
                    (1, 0),
                    f"Non-pipe IPC module '{forbidden_ipc}' violates AE-09; CLIs must communicate only via pipes.",
                )
            )
    return violations


def evaluate_pipe_isolation(
    parsed_modules: Sequence[ParsedModule],
    repo_root: Path,
    thresholds: FitnessThresholds,
) -> list[FitnessViolation]:
    """Enforce FF-08: forbid peer CLI internal package imports and non-pipe IPC modules."""
    if not thresholds.check_pipe_isolation:
        return []
    own_packages = discover_own_packages(repo_root, parsed_modules)
    peer_packages = KNOWN_CLI_INTERNAL_PACKAGES - own_packages
    violations: list[FitnessViolation] = []
    for module in parsed_modules:
        violations.extend(_evaluate_module_imports(module, peer_packages, check_ipc=not _is_test_module(module)))
        violations.extend(_check_cross_repo_dynamic_loads(module))
    return violations
