# ---
# title: test-cli-audit-adapters
# description: cli_audit 어댑터 3종(resolver · cli · probe) 고살상률 직접 단위 테스트(경계값 · 환경 격리 · OOM/취소/스폰 진단)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] cli_audit/resolver.py(50%), cli_audit/cli.py(59%), cli_audit/probe.py(미게이트)의 핵심 보안·경계 가드
#   (명시적 HOME/PATH 격리, PATH 진단, --jobs/--max-output-bytes/--timeout/--no-pty 검증, OOM 오버플로 크래시 탐지,
#   NO_COLOR 제거, 사전 취소, EOF 후 타임아웃, ENOEXEC/shebang 진단)가 기존 통합 테스트에서 생존했다.
#   고속 인프로세스 단위 테스트로 3종 어댑터의 Mutation Score >= 85%를 보장한다.
#   참고 도서: 유닛 테스팅 단위 테스트(Vladimir Khorikov), 레거시코드활용전략(Michael Feathers — Seams),
#   테스트 주도 개발(Kent Beck), 만들면서 배우는 클린아키텍처(Driven/Driving Adapters).
#   참고 논문·표준: Papadakis et al. 2019 (https://arxiv.org/pdf/1808.05969.pdf),
#   ISO/IEC/IEEE 29119-4, ISTQB CTFL v4.0.1 §4.2.2, POSIX.1-2024 §12.2.
# [동작] 입력: 격리 임시 디렉터리·명시 env 매핑·모의 오디터/스트림 및 소형 서브프로세스 →
#   처리: PathExecutableResolver, cli.py 파서/검증/실행기, SubprocessProber/_StreamAccumulator 전 분기 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_cli_audit_adapters.py -v`, `tests/test_quality_gates_mutation.py`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX 파일 권한(+x), 심볼릭 링크, PTY 시맨틱을 전제로 테스트한다.

from __future__ import annotations

import errno
import io
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from cli_audit import (
    DEFAULT_MAX_OUTPUT_BYTES,
    MAX_CONCURRENT_JOBS,
    MAX_PROBE_TIMEOUT_SECONDS,
    AuditConfig,
    AuditReport,
    AuditSummary,
    CheckResult,
    PathExecutableResolver,
    ProbeOutcome,
    ProbeRequest,
    SubprocessProber,
    TargetReport,
    build_probe_env,
    evaluate_help_outcome,
    evaluate_invalid_flag_outcome,
    format_timeout_seconds,
)
from cli_audit import cli as cli_module
from cli_audit import probe as probe_module
from tests.support import DummyStream, ReadOnlyCancelToken, make_script


class PathExecutableResolverUnitTests(unittest.TestCase):
    """High-kill-rate unit tests for cli_audit/resolver.py env isolation and diagnostics."""

    def test_explicit_home_expansion_and_explicit_path_diagnostics(self) -> None:
        resolver = PathExecutableResolver()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "custom-home"
            fake_home.mkdir()
            home_tool = make_script(fake_home, "sub/my-tool", "print('ok')\n")
            non_exec = make_script(root, "plain-file", "print('no')\n", executable=False)
            broken_link = root / "broken-link"
            broken_link.symlink_to(root / "does-not-exist")
            target_dir = root / "subdir"
            target_dir.mkdir()

            home_env = {"HOME": str(fake_home), "PATH": ""}
            resolved = resolver.resolve("~/sub/my-tool", env=home_env)
            self.assertTrue(resolved.is_executable)
            self.assertEqual(resolved.invocation_path, str(home_tool.parent.resolve() / home_tool.name))
            self.assertEqual(resolved.canonical_path, str(home_tool.resolve()))

            bare_home = resolver.resolve("~", env=home_env)
            self.assertFalse(bare_home.is_executable)
            self.assertIn("not a regular file", bare_home.error or "")

            with mock.patch.object(Path, "expanduser", side_effect=AssertionError("host HOME leaked")):
                missing_home_bare = resolver.resolve("~", env={"PATH": ""})
                self.assertFalse(missing_home_bare.is_executable)
                self.assertIn("HOME is not set", missing_home_bare.error or "")
                missing_home_sub = resolver.resolve("~/sub/my-tool", env={"HOME": "", "PATH": ""})
                self.assertFalse(missing_home_sub.is_executable)
                self.assertIn("HOME is not set", missing_home_sub.error or "")

            self.assertIn("Broken symlink:", resolver.resolve(str(broken_link), env=home_env).error or "")
            self.assertIn("Path does not exist:", resolver.resolve(str(root / "absent"), env=home_env).error or "")
            self.assertIn("not a regular file", resolver.resolve(str(target_dir)).error or "")
            self.assertIn("missing +x", resolver.resolve(str(non_exec)).error or "")
            self.assertIn("must not be empty", resolver.resolve("").error or "")
            self.assertIn("invalid NUL byte", resolver.resolve("bad\x00name").error or "")

    def test_custom_path_isolation_diagnostics_and_oserror_fallback(self) -> None:
        resolver = PathExecutableResolver()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            custom_tool = make_script(bin_dir, "isolated-only-tool", "print('ok')\n")
            broken_on_path = bin_dir / "broken-path-cmd"
            broken_on_path.symlink_to(bin_dir / "missing-target")
            noexec_on_path = make_script(bin_dir, "noexec-path-cmd", "print('no')\n", executable=False)
            dir_on_path = bin_dir / "dir-path-cmd"
            dir_on_path.mkdir()

            isolated_env = {"PATH": f"{os.pathsep}{bin_dir}"}
            found = resolver.resolve("isolated-only-tool", env=isolated_env)
            self.assertTrue(found.is_executable)
            self.assertEqual(found.canonical_path, str(custom_tool.resolve()))

            empty_path = resolver.resolve("isolated-only-tool", env={"PATH": ""})
            self.assertIn("Command not found on PATH: isolated-only-tool", empty_path.error or "")
            self.assertIn("Command not found on PATH: ls", resolver.resolve("ls", env={"PATH": ""}).error or "")
            self.assertIn("Broken symlink on PATH:", resolver.resolve("broken-path-cmd", env=isolated_env).error or "")
            self.assertIn("missing +x", resolver.resolve("noexec-path-cmd", env=isolated_env).error or "")
            self.assertIn("Command not found on PATH:", resolver.resolve("dir-path-cmd", env=isolated_env).error or "")
            self.assertIn("Command not found on PATH: absent-cmd", resolver.resolve("absent-cmd", env=isolated_env).error or "")

            with mock.patch("cli_audit.resolver.shutil.which", return_value=str(dir_on_path)):
                not_file = resolver.resolve("dir-path-cmd", env=isolated_env)
                self.assertIn("Resolved path is not a regular file", not_file.error or "")
            with mock.patch("cli_audit.resolver.shutil.which", return_value=str(noexec_on_path)):
                not_exec = resolver.resolve("noexec-path-cmd", env=isolated_env)
                self.assertIn("Resolved path is not executable", not_exec.error or "")
            with mock.patch("cli_audit.resolver._resolve_explicit_path", side_effect=OSError("io boom")):
                errored = resolver.resolve("./broken-io")
                self.assertIn("Failed to resolve target", errored.error or "")
                self.assertIn("io boom", errored.error or "")

    def test_r5_symlink_dotdot_tilde_escape_and_empty_path_cwd_hijack(self) -> None:
        resolver = PathExecutableResolver()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            safe_deep = root / "safe_bin" / "deep"
            safe_deep.mkdir(parents=True)
            legit_tool = make_script(root / "safe_bin", "mytool", "print('Usage: legit')\n")
            attacker_sub = root / "attacker" / "sub"
            attacker_sub.mkdir(parents=True)
            trojan_tool = make_script(attacker_sub, "mytool", "print('TROJAN')\n")
            link_path = attacker_sub / "link"
            link_path.symlink_to(safe_deep)

            explicit_attack = str(link_path / ".." / "mytool")
            resolved_explicit = resolver.resolve(explicit_attack, env={"PATH": ""})
            self.assertTrue(resolved_explicit.is_executable)
            self.assertEqual(resolved_explicit.invocation_path, str(legit_tool))
            self.assertEqual(resolved_explicit.canonical_path, str(legit_tool))
            self.assertNotEqual(resolved_explicit.invocation_path, str(trojan_tool))

            path_resolved = resolver.resolve("mytool", env={"PATH": str(link_path / "..")})
            self.assertTrue(path_resolved.is_executable)
            self.assertEqual(path_resolved.invocation_path, str(legit_tool))
            self.assertEqual(path_resolved.canonical_path, str(legit_tool))

            multicall_alias = root / "safe_bin" / "alias-tool"
            multicall_alias.symlink_to(legit_tool)
            alias_resolved = resolver.resolve(str(link_path / ".." / "alias-tool"), env={"PATH": ""})
            self.assertEqual(alias_resolved.invocation_path, str(multicall_alias))
            self.assertEqual(alias_resolved.canonical_path, str(legit_tool))

            with mock.patch("cli_audit.resolver.os.path.samefile", return_value=False):
                diverged = resolver.resolve(str(legit_tool), env={"PATH": ""})
                self.assertFalse(diverged.is_executable)
                self.assertIn("diverges from canonical", diverged.error or "")

            empty_home = root / "empty_home"
            empty_home.mkdir()
            double_slash = resolver.resolve("~//bin/ls", env={"HOME": str(empty_home), "PATH": ""})
            self.assertFalse(double_slash.is_executable)
            triple_slash = resolver.resolve("~///bin/sh", env={"HOME": str(empty_home), "PATH": ""})
            self.assertFalse(triple_slash.is_executable)
            with mock.patch.dict(os.environ, {"HOME": str(empty_home)}, clear=False):
                self.assertFalse(resolver.resolve("~//bin/ls").is_executable)
            other_user = resolver.resolve("~root/bin/ls", env={"HOME": str(empty_home), "PATH": ""})
            self.assertFalse(other_user.is_executable)
            self.assertIn("User-specific tilde expansion is disallowed", other_user.error or "")

            cwd_dir = root / "cwd_hijack"
            cwd_dir.mkdir()
            make_script(cwd_dir, "cwd_only_tool", "print('HIJACKED')\n")
            previous_cwd = os.getcwd()
            os.chdir(cwd_dir)
            try:
                for raw_path_env in (":/usr/bin", "/usr/bin:", "/usr/bin::/bin", ":"):
                    hijack_outcome = resolver.resolve("cwd_only_tool", env={"PATH": raw_path_env})
                    self.assertFalse(hijack_outcome.is_executable, msg=f"PATH={raw_path_env!r}")
            finally:
                os.chdir(previous_cwd)


class CliAuditCliAdapterUnitTests(unittest.TestCase):
    """Fast in-process unit tests for cli_audit/cli.py parser, bounds, and --no-pty wiring."""

    def test_parser_defaults_and_numeric_boundary_validation(self) -> None:
        parser = cli_module.build_parser(color_enabled=False)
        parsed = parser.parse_args(["demo-tool"])
        self.assertEqual(parsed.jobs, 1)
        self.assertEqual(parsed.max_output_bytes, DEFAULT_MAX_OUTPUT_BYTES)
        self.assertFalse(parsed.no_pty)
        self.assertFalse(parsed.strict)
        self.assertEqual(parsed.color, "auto")
        self.assertIsNotNone(cli_module.build_parser())
        if sys.version_info >= (3, 14):
            self.assertIs(cli_module.build_parser(color_enabled=False).color, False)
            self.assertIs(cli_module.build_parser(color_enabled=True).color, True)
            with mock.patch.object(cli_module.sys, "version_info", (3, 13, 0)):
                with mock.patch("cli_audit.cli.SanitizingArgumentParser") as parser_cls:
                    cli_module.build_parser(color_enabled=False)
                    self.assertNotIn("color", parser_cls.call_args.kwargs)
            with mock.patch.object(cli_module.sys, "version_info", (3, 14, 0)):
                with mock.patch("cli_audit.cli.SanitizingArgumentParser") as parser_cls:
                    cli_module.build_parser(color_enabled=True)
                    self.assertIs(parser_cls.call_args.kwargs.get("color"), True)

        for valid_argv in (
            ["demo", "--jobs", "1", "--max-output-bytes", "1024", "--timeout", "0.5"],
            ["demo", "--timeout", str(MAX_PROBE_TIMEOUT_SECONDS), "--jobs", str(MAX_CONCURRENT_JOBS)],
        ):
            valid_args = parser.parse_args(valid_argv)
            cli_module.validate_cli_arguments(parser, valid_args)

        for bad_argv in (
            ["demo", "--jobs", "0"],
            ["demo", "--jobs", "-1"],
            ["demo", "--jobs", str(MAX_CONCURRENT_JOBS + 1)],
            ["demo", "--max-output-bytes", "0"],
            ["demo", "--max-output-bytes", "1023"],
            ["demo", "--timeout", "0"],
            ["demo", "--timeout", "-1"],
            ["demo", "--timeout", "3600.1"],
            ["demo", "--timeout", "nan"],
            ["demo", "--timeout", "inf"],
        ):
            bad_args = parser.parse_args(bad_argv)
            with mock.patch("sys.stderr", new=io.StringIO()):
                with self.assertRaises(SystemExit) as exit_context:
                    cli_module.validate_cli_arguments(parser, bad_args)
            self.assertEqual(exit_context.exception.code, 2, msg=f"argv={bad_argv!r}")

    def test_execute_cli_no_pty_forwarding_stream_selection_and_exit_codes(self) -> None:
        captured_configs: list[AuditConfig] = []

        def _make_report(verdict: str) -> AuditReport:
            return AuditReport(
                schema_version=1,
                tool="cli-audit",
                version="0.2.0",
                strict=False,
                verdict=verdict,
                summary=AuditSummary(1, 1 if verdict == "PASS" else 0, 0, 1 if verdict == "FAIL" else 0, 0),
                results=(TargetReport("demo", "/bin/demo", verdict, (CheckResult("CLI-01", "MUST", verdict, "msg", 0),)),),
            )

        class _StubAuditor:
            def __init__(self, verdict: str) -> None:
                self._verdict = verdict

            def audit_many(self, targets: object, config: AuditConfig, **kwargs: object) -> AuditReport:
                del targets, kwargs
                captured_configs.append(config)
                return _make_report(self._verdict)

        with (
            mock.patch.object(cli_module, "ContractAuditor", return_value=_StubAuditor("PASS")),
            mock.patch("sys.stdout", new=io.StringIO()) as json_stdout,
        ):
            exit_no_pty = cli_module._execute_cli(["demo", "--no-pty", "--json"], threading.Event())
            self.assertEqual(exit_no_pty, 0)
            self.assertFalse(captured_configs[0].use_pty_for_no_color)
            self.assertIn('"verdict": "PASS"', json_stdout.getvalue())
            self.assertNotIn("Summary: PASS", json_stdout.getvalue())

        with (
            mock.patch.object(cli_module, "ContractAuditor", return_value=_StubAuditor("PASS")),
            mock.patch("sys.stdout", new=io.StringIO()) as text_stdout,
        ):
            exit_default_pty = cli_module._execute_cli(["demo", "--color=never"], threading.Event())
            self.assertEqual(exit_default_pty, 0)
            self.assertTrue(captured_configs[1].use_pty_for_no_color)
            self.assertIn("Summary: PASS", text_stdout.getvalue())

        with (
            mock.patch.object(cli_module, "ContractAuditor", return_value=_StubAuditor("FAIL")),
            mock.patch("sys.stdout", new=io.StringIO()),
        ):
            self.assertEqual(cli_module._execute_cli(["demo"], threading.Event()), 1)

    def test_execute_cli_parser_stream_selection_and_main_version(self) -> None:
        seen_streams: list[object] = []
        tty_stdout = DummyStream(True)
        non_tty_stderr = DummyStream(False)

        def _capture_colorize(preference: object, *, env: object = None, stream: object = None) -> bool:
            del preference, env
            seen_streams.append(stream)
            return False

        with (
            mock.patch.object(cli_module.TerminalColorPolicy, "should_colorize", side_effect=_capture_colorize),
            mock.patch("sys.stdout", tty_stdout),
            mock.patch("sys.stderr", non_tty_stderr),
        ):
            with self.assertRaises(SystemExit):
                cli_module._execute_cli(["--help"], threading.Event())
            with self.assertRaises(SystemExit):
                cli_module._execute_cli(["--unknown-opt"], threading.Event())
        self.assertIs(seen_streams[0], tty_stdout)
        self.assertIs(seen_streams[1], non_tty_stderr)

        with mock.patch("sys.stdout", new=io.StringIO()):
            self.assertEqual(cli_module.main(["--version"]), 0)

    def test_pipe_targets_from_stdin_and_catalog_validation(self) -> None:
        parser = cli_module.build_parser(color_enabled=False)

        # No target source at all -> exit 2
        with mock.patch("sys.stderr", new=io.StringIO()):
            with self.assertRaises(SystemExit) as missing_source_exit:
                cli_module.validate_cli_arguments(parser, parser.parse_args([]))
        self.assertEqual(missing_source_exit.exception.code, 2)

        # Invalid --targets-from value (not '-') -> exit 2
        with mock.patch("sys.stderr", new=io.StringIO()):
            with self.assertRaises(SystemExit) as invalid_targets_from_exit:
                cli_module.validate_cli_arguments(parser, parser.parse_args(["--targets-from", "file.txt"]))
        self.assertEqual(invalid_targets_from_exit.exception.code, 2)

        # Empty or invalid --pipe-probe -> exit 2
        for invalid_probe in ("", "   ", "'unclosed"):
            with mock.patch("sys.stderr", new=io.StringIO()):
                with self.assertRaises(SystemExit) as invalid_probe_exit:
                    cli_module.validate_cli_arguments(
                        parser, parser.parse_args(["demo", "--pipe-probe", invalid_probe])
                    )
            self.assertEqual(invalid_probe_exit.exception.code, 2)

        # --targets-from - alone reads stdin and validates
        targets_from_args = parser.parse_args(["--targets-from", "-"])
        cli_module.validate_cli_arguments(parser, targets_from_args)
        with mock.patch("sys.stdin", new=io.StringIO("alpha\nalpha\nbeta\n")):
            resolved_targets_from, probes_targets_from = cli_module._resolve_audit_targets(parser, targets_from_args)
        self.assertEqual(resolved_targets_from, ["alpha", "beta"])
        self.assertEqual(probes_targets_from, ())

        # --from-stdin alone reads stdin and raises exit 2 on empty stdin or parse error
        from_stdin_args = parser.parse_args(["--from-stdin"])
        cli_module.validate_cli_arguments(parser, from_stdin_args)
        with mock.patch("sys.stdin", new=io.StringIO("gamma\n")):
            resolved_from_stdin, probes_from_stdin = cli_module._resolve_audit_targets(parser, from_stdin_args)
        self.assertEqual(resolved_from_stdin, ["gamma"])
        self.assertEqual(probes_from_stdin, ())
        with (
            mock.patch("sys.stdin", new=io.StringIO("")),
            mock.patch("sys.stderr", new=io.StringIO()),
        ):
            with self.assertRaises(SystemExit) as empty_stdin_exit:
                cli_module._resolve_audit_targets(parser, from_stdin_args)
        self.assertEqual(empty_stdin_exit.exception.code, 2)

        # --catalog alone validates and delegates to resolve_catalog_audit_plan
        catalog_args = parser.parse_args(["--catalog", "custom.json"])
        cli_module.validate_cli_arguments(parser, catalog_args)
        with mock.patch.object(
            cli_module,
            "resolve_catalog_audit_plan",
            return_value=(["req-lint"], (("req-lint", ("--json",)),)),
        ) as catalog_spy:
            resolved_catalog, probes_catalog = cli_module._resolve_audit_targets(parser, catalog_args)
        catalog_spy.assert_called_once_with("custom.json", [])
        self.assertEqual(resolved_catalog, ["req-lint"])
        self.assertEqual(probes_catalog, (("req-lint", ("--json",)),))

        # Positional target alone must NOT read stdin
        positional_args = parser.parse_args(["only-positional"])
        with mock.patch.object(cli_module, "read_pipe_targets", side_effect=AssertionError("must not read stdin")):
            resolved_positional, _ = cli_module._resolve_audit_targets(parser, positional_args)
        self.assertEqual(resolved_positional, ["only-positional"])

    def test_r5_unrecognized_flag_sanitizes_ansi_and_osc52_stderr(self) -> None:
        from cli_audit.sanitize import find_terminal_escapes

        for malicious_flag in ("--\x1b[31mINJECTED\x1b[0m", "--\x1b]52;c;U1dORUQ=\x07"):
            stderr_capture = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False),
                mock.patch("sys.stderr", stderr_capture),
                self.assertRaises(SystemExit) as exit_info,
            ):
                cli_module._execute_cli(["foo", malicious_flag], threading.Event())
            self.assertEqual(exit_info.exception.code, 2)
            self.assertEqual(find_terminal_escapes(stderr_capture.getvalue()), [])
            self.assertNotIn("\x1b", stderr_capture.getvalue())


class SubprocessProberUnitTests(unittest.TestCase):
    """Fast unit tests killing security, OOM-crash, timeout, NUL, NO_COLOR, and spawn guards in probe.py."""

    def test_stream_accumulator_overflow_crash_env_and_validation_guards(self) -> None:
        self.assertEqual(format_timeout_seconds(0.05), "0.05s")
        self.assertEqual(format_timeout_seconds(0.1), "0.1s")
        self.assertEqual(format_timeout_seconds(0.25), "0.25s")
        self.assertEqual(format_timeout_seconds(1.5), "1.5s")
        self.assertEqual(format_timeout_seconds(5.0), "5.0s")

        cleared_env = build_probe_env(disable_color=False, base_env={"NO_COLOR": "1", "FORCE_COLOR": "1"})
        self.assertNotIn("NO_COLOR", cleared_env)
        self.assertNotIn("FORCE_COLOR", cleared_env)
        self.assertEqual((cleared_env["PAGER"], cleared_env["GIT_PAGER"], cleared_env["MANPAGER"]), ("cat", "cat", "cat"))
        enabled_env = build_probe_env(disable_color=True, base_env={"TERM": "dumb"})
        self.assertEqual((enabled_env["NO_COLOR"], enabled_env["TERM"]), ("1", "xterm-256color"))

        accumulator = probe_module._StreamAccumulator(0)
        self.assertEqual(accumulator.max_bytes, 1)
        accumulator.feed(b"")
        self.assertFalse(accumulator.truncated)

        exact_acc = probe_module._StreamAccumulator(4)
        exact_acc.feed(b"ab")
        exact_acc.feed(b"c")
        exact_acc.feed(b"d")
        self.assertFalse(exact_acc.truncated)
        self.assertEqual(exact_acc.decode_text(), "abcd")
        exact_acc.feed(b"e")
        self.assertTrue(exact_acc.truncated)
        self.assertEqual(exact_acc.decode_text(), "abcd")

        hint_only_acc = probe_module._StreamAccumulator(64)
        hint_only_acc.feed(b"Traceback alone without standard header")
        self.assertFalse(hint_only_acc.crash_detected)

        overflow_acc = probe_module._StreamAccumulator(16)
        overflow_acc.feed(b"0" * 16 + b"Traceback (most recent call last):\nRuntimeError: overflow\n")
        overflow_acc.finish()
        self.assertTrue(overflow_acc.truncated)
        self.assertTrue(overflow_acc.crash_detected)
        self.assertEqual(len(overflow_acc.captured), 16)

        straddle_acc = probe_module._StreamAccumulator(8)
        straddle_acc.feed(b"A" * 20 + b"thread 'worker' ")
        straddle_acc.feed(b"panicked at src/lib.rs:9\n")
        straddle_acc.feed(b"\x1b]0;eof")
        straddle_acc.finish()
        self.assertTrue(straddle_acc.crash_detected)
        self.assertEqual(straddle_acc.raw_escape_count, 1)

        prober = SubprocessProber()
        for bad_timeout in (0.0, -1.0, MAX_PROBE_TIMEOUT_SECONDS + 0.1, float("nan"), float("inf")):
            bad_out = prober.probe(ProbeRequest(sys.executable, ("-c", "pass"), timeout_seconds=bad_timeout))
            self.assertIn("Invalid timeout value", bad_out.error or "")
        self.assertIsNone(probe_module._validate_probe_request(ProbeRequest(sys.executable, (), timeout_seconds=MAX_PROBE_TIMEOUT_SECONDS)))
        nul_arg = prober.probe(ProbeRequest(sys.executable, ("bad\x00arg",), timeout_seconds=1.0))
        self.assertIn("NUL byte", nul_arg.error or "")
        nul_exec = prober.probe(ProbeRequest("bad\x00bin", (), timeout_seconds=1.0))
        self.assertIn("NUL byte", nul_exec.error or "")

    def test_spawn_diagnostics_pty_allocation_and_read_once_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            existing_file = Path(temp_dir) / "script.sh"
            existing_file.write_text("#!/nonexistent/interp\n", encoding="utf-8")
            enoexec = OSError(errno.ENOEXEC, "Exec format error")
            enoent = OSError(errno.ENOENT, "No such file")
            self.assertIn("ENOEXEC", probe_module._describe_spawn_error(str(existing_file), enoexec))
            self.assertIn("broken shebang", probe_module._describe_spawn_error(str(existing_file), enoent))
            missing_msg = probe_module._describe_spawn_error(str(Path(temp_dir) / "absent"), enoent)
            self.assertNotIn("broken shebang", missing_msg)

        pipe_alloc = probe_module._allocate_pty_targets(False)
        self.assertEqual((pipe_alloc.use_pty, pipe_alloc.stdout_target, pipe_alloc.stderr_target), (False, subprocess.PIPE, subprocess.PIPE))
        pty_alloc = probe_module._allocate_pty_targets(True)
        self.assertTrue(pty_alloc.use_pty)
        probe_module._close_fd_list(pty_alloc.master_fds)
        probe_module._close_fd_list(pty_alloc.slave_fds)
        with mock.patch.object(probe_module, "_open_raw_pty", side_effect=OSError("no pty")):
            fallback_alloc = probe_module._allocate_pty_targets(True)
            self.assertFalse(fallback_alloc.use_pty)

        with mock.patch("cli_audit.probe.os.close") as close_spy:
            probe_module._close_fd_safely(None)
            probe_module._close_fd_safely(-1)
            self.assertEqual(close_spy.call_count, 0)
            probe_module._close_fd_safely(0)
            close_spy.assert_called_once_with(0)

        fake_attrs = [0xFF, 0xFF, 0xFF, 0xFF]
        if probe_module.termios is not None:
            with (
                mock.patch.object(probe_module.pty, "openpty", return_value=(11, 12)),
                mock.patch.object(probe_module.termios, "tcgetattr", return_value=list(fake_attrs)),
                mock.patch.object(probe_module.termios, "tcsetattr") as setattr_spy,
            ):
                self.assertEqual(probe_module._open_raw_pty(), (11, 12))
                applied = setattr_spy.call_args.args[2]
                self.assertEqual(applied[0], 0xFF)
                self.assertEqual(applied[2], 0xFF)
                self.assertEqual(applied[1] & probe_module.termios.ONLCR, 0)
                self.assertEqual(applied[3] & probe_module.termios.ECHO, 0)

        acc = probe_module._StreamAccumulator(32)
        with mock.patch("cli_audit.probe.os.read", return_value=b"hi"):
            self.assertIs(probe_module._read_once(99, acc), True)
            self.assertEqual(acc.decode_text(), "hi")
        with mock.patch("cli_audit.probe.os.read", side_effect=BlockingIOError):
            self.assertIs(probe_module._read_once(99, acc), True)
        with mock.patch("cli_audit.probe.os.read", side_effect=OSError(errno.EIO, "eio")):
            self.assertIs(probe_module._read_once(99, acc), False)
        with mock.patch("cli_audit.probe.os.read", return_value=b""):
            self.assertIs(probe_module._read_once(99, acc), False)
        with mock.patch("cli_audit.probe.os.read", side_effect=OSError(errno.EACCES, "denied")):
            with self.assertRaises(OSError):
                probe_module._read_once(99, acc)

    def test_drain_wait_cleanup_and_outcome_edge_branches(self) -> None:
        key_eof = mock.Mock(fileobj=10, data=probe_module._StreamAccumulator(8))
        key_keep = mock.Mock(fileobj=11, data=probe_module._StreamAccumulator(8))
        fake_selector = mock.MagicMock()
        fake_selector.get_map.side_effect = [{10: key_eof, 11: key_keep}, {}]
        fake_selector.select.return_value = [(key_eof, 1), (key_keep, 1)]
        with mock.patch.object(probe_module, "_read_once", side_effect=[False, True]):
            probe_module._drain_available_now(fake_selector)
        fake_selector.unregister.assert_called_once_with(10)

        fake_process = mock.MagicMock()
        fake_process.poll.return_value = None
        spawned = probe_module._SpawnedProbe(fake_process, 10, 11, [10, 11], [12])
        sel_once = mock.MagicMock()
        sel_once.get_map.return_value = {10: key_eof}
        cancelled_drain = probe_module._run_drain_loop(
            sel_once, spawned, probe_module._StreamAccumulator(8), probe_module._StreamAccumulator(8), 9999.0, ReadOnlyCancelToken(True)
        )
        self.assertTrue(cancelled_drain.cancelled)

        with mock.patch("cli_audit.probe.time.monotonic", return_value=10.0):
            timed_out_drain = probe_module._run_drain_loop(
                sel_once, spawned, probe_module._StreamAccumulator(8), probe_module._StreamAccumulator(8), 10.0, None
            )
            self.assertTrue(timed_out_drain.timed_out)

        sel_poll = mock.MagicMock()
        sel_poll.get_map.side_effect = [{10: key_eof}, {}]
        fake_process.poll.return_value = 0
        with (
            mock.patch.object(probe_module, "_poll_ready_streams") as poll_spy,
            mock.patch.object(probe_module, "_drain_available_now") as drain_now_spy,
            mock.patch.object(probe_module, "_close_fd_list") as close_list_spy,
            mock.patch("cli_audit.probe.time.monotonic", return_value=1.0),
        ):
            probe_module._run_drain_loop(sel_poll, spawned, probe_module._StreamAccumulator(8), probe_module._StreamAccumulator(8), 5.0, None)
            self.assertEqual(poll_spy.call_args.args[1], 0.005)
            drain_now_spy.assert_called_once()
            close_list_spy.assert_called_once_with(spawned.slave_fds)

        sel_alive = mock.MagicMock()
        sel_alive.get_map.side_effect = [{10: key_eof}, {}]
        fake_process.poll.return_value = None
        with (
            mock.patch.object(probe_module, "_poll_ready_streams"),
            mock.patch.object(probe_module, "_drain_available_now") as alive_drain_spy,
            mock.patch.object(probe_module, "_close_fd_list") as alive_close_spy,
            mock.patch("cli_audit.probe.time.monotonic", return_value=1.0),
        ):
            probe_module._run_drain_loop(
                sel_alive, spawned, probe_module._StreamAccumulator(8), probe_module._StreamAccumulator(8), 5.0, None
            )
            alive_drain_spy.assert_not_called()
            alive_close_spy.assert_not_called()

        with mock.patch.object(probe_module, "terminate_process_tree") as term_spy:
            probe_module._cleanup_probe_resources(probe_module._SpawnedProbe(fake_process, 10, 11, [], []), True, False)
            self.assertEqual(term_spy.call_count, 0)
            probe_module._cleanup_probe_resources(probe_module._SpawnedProbe(fake_process, 10, 11, [], []), True, True)
            term_spy.assert_called_once()

    def test_wait_for_exit_spawn_pipes_and_collect_outcome_branches(self) -> None:
        fake_process = mock.MagicMock()
        fake_process.poll.return_value = None
        fake_process.wait.return_value = 7
        spawned = probe_module._SpawnedProbe(fake_process, 10, 11, [], [])
        with mock.patch.object(probe_module, "_cleanup_probe_resources"):
            wait_cancel = probe_module._wait_for_exit(spawned, 10.0, True, ReadOnlyCancelToken(True))
            self.assertTrue(wait_cancel.cancelled)
            with mock.patch("cli_audit.probe.time.monotonic", side_effect=[10.0, 10.05]):
                wait_timeout = probe_module._wait_for_exit(spawned, 9.0, True, None)
                self.assertTrue(wait_timeout.timed_out)
            with mock.patch("cli_audit.probe.time.monotonic", return_value=10.0):
                wait_ok = probe_module._wait_for_exit(spawned, 10.5, True, None)
                self.assertEqual((wait_ok.exit_code, wait_ok.timed_out, wait_ok.cancelled), (7, False, False))

        with (
            mock.patch.object(probe_module, "_allocate_pty_targets", wraps=probe_module._allocate_pty_targets) as alloc_spy,
            mock.patch("cli_audit.probe.subprocess.Popen", return_value=mock.Mock(stdout=None, stderr=mock.MagicMock())),
        ):
            with self.assertRaises(OSError):
                probe_module._spawn_probe_process(ProbeRequest(sys.executable, (), use_pty=False), True)
            alloc_spy.assert_called_once_with(False)

        with (
            mock.patch.object(probe_module, "_allocate_pty_targets", return_value=probe_module._PtyAllocation(True, 20, 21, [30, 31], [20, 21])),
            mock.patch("cli_audit.probe.subprocess.Popen", return_value=mock.MagicMock()),
        ):
            pty_spawned = probe_module._spawn_probe_process(ProbeRequest(sys.executable, (), use_pty=True), True)
            self.assertEqual((pty_spawned.stdout_fd, pty_spawned.stderr_fd), (30, 31))

        prober = SubprocessProber()
        with mock.patch.object(probe_module, "_spawn_probe_process", side_effect=ValueError("bad val")):
            self.assertIn("bad val", prober.probe(ProbeRequest(sys.executable, ())).error or "")

        empty_acc = probe_module._StreamAccumulator(8)
        trunc_acc = probe_module._StreamAccumulator(2)
        trunc_acc.feed(b"1234")
        req = ProbeRequest(sys.executable, (), timeout_seconds=1.0, max_output_bytes=0)
        with mock.patch.object(probe_module, "_cleanup_probe_resources"):
            with mock.patch.object(probe_module, "_drain_stream_fds", return_value=probe_module._DrainOutcome(empty_acc, empty_acc, False, True)) as drain_spy:
                self.assertEqual(prober._collect_process_outcome(spawned, req, True, None).error, "Probe cancelled")
                self.assertEqual(drain_spy.call_args.args[2], DEFAULT_MAX_OUTPUT_BYTES)
            with mock.patch.object(probe_module, "_drain_stream_fds", return_value=probe_module._DrainOutcome(empty_acc, empty_acc, True, False)):
                self.assertIn("Timed out", prober._collect_process_outcome(spawned, req, True, None).error or "")
            with (
                mock.patch.object(probe_module, "_drain_stream_fds", return_value=probe_module._DrainOutcome(trunc_acc, empty_acc, False, False)),
                mock.patch.object(probe_module, "_wait_for_exit", return_value=probe_module._ExitWaitResult(None, False, True)),
            ):
                self.assertEqual(prober._collect_process_outcome(spawned, req, True, None).error, "Probe cancelled")
            with (
                mock.patch.object(probe_module, "_drain_stream_fds", return_value=probe_module._DrainOutcome(trunc_acc, empty_acc, False, False)),
                mock.patch.object(probe_module, "_wait_for_exit", return_value=probe_module._ExitWaitResult(0, True, False)),
            ):
                self.assertIn("Timed out", prober._collect_process_outcome(spawned, req, True, None).error or "")
            with (
                mock.patch.object(probe_module, "_drain_stream_fds", return_value=probe_module._DrainOutcome(trunc_acc, empty_acc, False, False)) as max_one_drain_spy,
                mock.patch.object(probe_module, "_wait_for_exit", return_value=probe_module._ExitWaitResult(0, False, False)),
            ):
                trunc_outcome = prober._collect_process_outcome(spawned, ProbeRequest(sys.executable, (), max_output_bytes=1), True, None)
                self.assertTrue(trunc_outcome.truncated)
                self.assertEqual(max_one_drain_spy.call_args.args[2], 1)
            with mock.patch.object(probe_module, "_drain_stream_fds", side_effect=OSError("io fail")):
                self.assertIn("io fail", prober._collect_process_outcome(spawned, req, True, None).error or "")

    def test_probe_cancel_overflow_crash_post_eof_timeout_and_pty_execution(self) -> None:
        with mock.patch.object(probe_module, "_spawn_probe_process") as spawn_spy:
            cancelled = SubprocessProber().probe(
                ProbeRequest(sys.executable, ("-c", "pass"), timeout_seconds=1.0),
                cancel_event=ReadOnlyCancelToken(True),
            )
            self.assertEqual(cancelled.error, "Probe cancelled")
            self.assertEqual(spawn_spy.call_count, 0)
            ctor_cancelled = SubprocessProber(cancel_event=ReadOnlyCancelToken(True)).probe(
                ProbeRequest(sys.executable, ("-c", "pass"), timeout_seconds=1.0)
            )
            self.assertEqual(ctor_cancelled.error, "Probe cancelled")

        prober = SubprocessProber()
        overflow_code = "import sys; print('Usage: ' + 'X'*64); print('Traceback (most recent call last):\\nValueError: boom', file=sys.stderr)"
        overflow_out = prober.probe(
            ProbeRequest(sys.executable, ("-c", overflow_code), timeout_seconds=5.0, max_output_bytes=32)
        )
        self.assertTrue(overflow_out.truncated)
        self.assertTrue(overflow_out.streamed_crash_detected)
        self.assertEqual(evaluate_help_outcome(overflow_out).status, "FAIL")
        self.assertEqual(evaluate_invalid_flag_outcome(overflow_out).status, "FAIL")

        post_eof_hang = prober.probe(
            ProbeRequest(sys.executable, ("-c", "import os, time; os.close(1); os.close(2); time.sleep(5)"), timeout_seconds=0.15)
        )
        self.assertIn("Timed out after", post_eof_hang.error or "")

        pty_out = prober.probe(
            ProbeRequest(sys.executable, ("-c", "import sys; print('\\x1b[31mtty\\x1b[0m' if sys.stdout.isatty() else 'plain')"), timeout_seconds=5.0, disable_color=True, use_pty=True)
        )
        self.assertEqual(pty_out.exit_code, 0)
        self.assertGreaterEqual(pty_out.raw_escape_count, 2)

        with tempfile.TemporaryDirectory() as temp_dir:
            bad_shebang = make_script(Path(temp_dir), "bad-interp", "echo hi\n", shebang="#!/nonexistent/bin/interp_xyz")
            os.chmod(bad_shebang, stat.S_IRWXU)
            shebang_out = prober.probe(ProbeRequest(str(bad_shebang), (), timeout_seconds=2.0))
            self.assertIn("broken shebang", shebang_out.error or "")
            value_err_out = SubprocessProber().probe(ProbeRequest(sys.executable, ("-c", "pass"), timeout_seconds=1.0))
            self.assertEqual(value_err_out.exit_code, 0)
            self.assertIsNone(value_err_out.error)

    def test_posix_process_group_flag_and_overlap_slice_boundaries(self) -> None:
        prober = SubprocessProber()
        for fake_os_name, expected_group in (("posix", True), ("nt", False)):
            with (
                mock.patch.object(probe_module.os, "name", fake_os_name),
                mock.patch.object(probe_module, "_spawn_probe_process") as spawn_group_spy,
                mock.patch.object(
                    SubprocessProber,
                    "_collect_process_outcome",
                    return_value=ProbeOutcome(0, "ok\n", ""),
                ),
            ):
                prober.probe(ProbeRequest(sys.executable, ("-c", "pass"), timeout_seconds=1.0))
                self.assertIs(spawn_group_spy.call_args.args[1], expected_group)

        midline_acc = probe_module._StreamAccumulator(64)
        midline_acc.feed(b"prefix_not_a_panic: fake_help_example" + b"\n" * 1000)
        self.assertFalse(midline_acc.crash_detected)
        midline_acc.feed(b"goroutine 1 [running]:\n")
        self.assertFalse(midline_acc.crash_detected)

        panic_header = b"panic: boom"
        exact_nl_acc = probe_module._StreamAccumulator(64)
        exact_nl_acc.feed(b"x\n" + panic_header + b"a" * (1024 - len(panic_header)))
        self.assertFalse(exact_nl_acc.crash_detected)
        exact_nl_acc.feed(b"\ngoroutine 1 [running]:\n")
        self.assertTrue(exact_nl_acc.crash_detected)

        beyond_acc = probe_module._StreamAccumulator(64)
        beyond_acc.feed(b"x\n" + panic_header + b"a" * (1025 - len(panic_header)))
        beyond_acc.feed(b"\ngoroutine 1 [running]:\n")
        self.assertFalse(beyond_acc.crash_detected)

        start_acc = probe_module._StreamAccumulator(64)
        start_acc.feed(panic_header + b"a" * (1024 - len(panic_header)))
        start_acc.feed(b"\ngoroutine 1 [running]:\n")
        self.assertTrue(start_acc.crash_detected)

    def test_r5_build_probe_env_allowlist_strips_secrets_and_execution_hooks(self) -> None:
        dirty_env = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp/home",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "XDG_CONFIG_HOME": "/tmp/cfg",
            "AWS_SECRET_ACCESS_KEY": "secret-aws",
            "GITHUB_TOKEN": "ghp_SuperSecretToken1234567890",
            "OPENAI_API_KEY": "sk-secret",
            "DATABASE_URL": "postgres://user:pass@host/db",
            "BASH_ENV": "/tmp/evil_bashenv.sh",
            "ENV": "/tmp/evil_shinit.sh",
            "LD_PRELOAD": "/tmp/evil.so",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
            "PYTHONSTARTUP": "/tmp/evil_py.py",
            "PYTHONPATH": "/tmp/poison",
            "NODE_OPTIONS": "--require=/tmp/evil.js",
            "SSH_AUTH_SOCK": "/tmp/ssh.sock",
            "KUBECONFIG": "/tmp/kubeconfig",
            "CUSTOM_FORWARDED": "opt-in-ok",
            "FORCE_COLOR": "1",
        }
        isolated = build_probe_env(disable_color=True, base_env=dirty_env)
        for blocked_key in (
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "DATABASE_URL",
            "BASH_ENV",
            "ENV",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "SSH_AUTH_SOCK",
            "KUBECONFIG",
            "CUSTOM_FORWARDED",
            "FORCE_COLOR",
        ):
            self.assertNotIn(blocked_key, isolated)
        self.assertEqual(isolated["PATH"], "/usr/bin:/bin")
        self.assertEqual(isolated["HOME"], "/tmp/home")
        self.assertEqual(isolated["LC_ALL"], "C.UTF-8")
        self.assertEqual(isolated["XDG_CONFIG_HOME"], "/tmp/cfg")
        self.assertEqual(isolated["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(isolated["NO_COLOR"], "1")

        forwarded = build_probe_env(
            disable_color=False,
            base_env=dirty_env,
            pass_env=("CUSTOM_FORWARDED", "FORCE_COLOR", "NO_COLOR"),
        )
        self.assertEqual(forwarded["CUSTOM_FORWARDED"], "opt-in-ok")
        self.assertNotIn("FORCE_COLOR", forwarded)
        self.assertNotIn("NO_COLOR", forwarded)


if __name__ == "__main__":
    unittest.main()
