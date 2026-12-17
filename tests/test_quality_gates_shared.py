# ---
# title: test-quality-gates-shared
# description: cli_runtime 공유 커널 및 quality_gates/shared.py 고살상률 단위 테스트(>= 85% Mutation Score)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] cli_runtime.py 공유 커널과 quality_gates/shared.py의 색상 우선순위·argv 사전 스캔·프로세스 그룹 회수·
#   취소 가능 격리 실행·시그널 가드·설정 스키마 검증·원자적 쓰기의 모든 분기를 높은 변이 살상률로 검증한다.
#   참고 도서: 유닛 테스팅 단위 테스트(Vladimir Khorikov), 리팩터링 2판, 데이터 중심 어플리케이션 설계.
#   참고 표준: POSIX.1-2024, no-color.org, RFC 8259, PEP 544.
# [동작] 입력: 합성 환경·argv·서브프로세스·취소 토큰·임시 설정 디렉터리 →
#   처리: cli_runtime과 quality_gates.shared 공개 API(비공개 헬퍼 직접 임포트 없음)의 정상·경계·오류 경로 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_quality_gates_shared.py -v`, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX killpg/SIGTERM 시맨틱을 전제로 하며 비-POSIX OS 분기는 모의 객체로 검증한다.

from __future__ import annotations

import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from cli_runtime import (
    CompositeCancellationToken,
    SanitizingArgumentParser,
    await_future_interruptibly,
    is_process_group_alive,
    run_cli_with_cancel_guards,
    sanitize_terminal_text,
    strip_format_characters,
    strip_terminal_escapes,
)
from quality_gates import (
    DEFAULT_MAX_OUTPUT_BYTES,
    SCHEMA_VERSION,
    GateConfig,
    apply_ansi_style,
    argv_requests_help,
    atomic_write_text,
    escape_c1_controls_for_json,
    extract_color_preference_from_argv,
    inject_broken_pipe,
    is_quarantined_bak_path,
    load_gate_config,
    resolve_confined_path,
    resolve_target_python,
    run_cli_with_signal_guards,
    run_isolated_command,
    sanitize_utf8_surrogates,
    should_colorize_stream,
    terminate_subprocess_group,
)
from quality_gates import shared as shared_module
from tests.support import DummyStream, ReadOnlyCancelToken, make_script


class QualityGatesSharedUnitTests(unittest.TestCase):
    """Direct high-kill-rate unit assertions for cli_runtime.py and quality_gates/shared.py."""

    def test_surrogate_c1_style_and_color_precedence(self) -> None:
        self.assertEqual(SCHEMA_VERSION, 1)
        self.assertEqual(sanitize_utf8_surrogates(""), "")
        self.assertEqual(sanitize_utf8_surrogates("a\udcffb"), "a\ufffdb")
        self.assertEqual(escape_c1_controls_for_json('{"k":"\x7f\x9b\x9d"}'), '{"k":"\\u007f\\u009b\\u009d"}')
        self.assertEqual(apply_ansi_style("PASS", "32", False), "PASS")
        self.assertEqual(apply_ansi_style("PASS", "32", True), "\x1b[32mPASS\x1b[0m")

        self.assertFalse(should_colorize_stream("never", {"FORCE_COLOR": "1"}, DummyStream(True)))
        self.assertTrue(should_colorize_stream("always", {"NO_COLOR": "1"}, DummyStream(False)))
        self.assertFalse(should_colorize_stream("auto", {"NO_COLOR": "1", "FORCE_COLOR": "1"}, DummyStream(True)))
        self.assertTrue(should_colorize_stream("auto", {"NO_COLOR": "", "FORCE_COLOR": "1"}, DummyStream(False)))
        self.assertFalse(should_colorize_stream("auto", {"FORCE_COLOR": "0"}, DummyStream(False)))
        self.assertFalse(should_colorize_stream("auto", {"PYTHON_COLORS": "0"}, DummyStream(True)))
        self.assertTrue(should_colorize_stream("auto", {"PYTHON_COLORS": "1"}, DummyStream(False)))
        self.assertFalse(should_colorize_stream("auto", {"TERM": "dumb"}, DummyStream(True)))
        self.assertTrue(should_colorize_stream("auto", {"TERM": "xterm-256color"}, DummyStream(True)))
        self.assertFalse(should_colorize_stream("auto", {}, DummyStream(False)))

    def test_argv_color_and_help_prescan(self) -> None:
        self.assertEqual(extract_color_preference_from_argv(["--color=never", "--help"]), "never")
        self.assertEqual(extract_color_preference_from_argv(["--color", "always", "x.py"]), "always")
        self.assertEqual(extract_color_preference_from_argv(["--color", "never", "--color=always"]), "always")
        self.assertEqual(extract_color_preference_from_argv(["--color=always", "--color=never"]), "never")
        self.assertEqual(extract_color_preference_from_argv(["--color"]), "auto")
        self.assertEqual(extract_color_preference_from_argv(["x", "--color", "never"]), "never")
        self.assertEqual(extract_color_preference_from_argv(["--", "--color=never"]), "auto")
        self.assertEqual(extract_color_preference_from_argv(["--color=invalid"]), "auto")
        self.assertEqual(extract_color_preference_from_argv(["--color=never=extra"]), "auto")
        self.assertEqual(extract_color_preference_from_argv(["--color", "bogus"]), "auto")
        self.assertEqual(
            extract_color_preference_from_argv(["--color", "--color", "never"], valid_modes=("--color", "never")),
            "--color",
        )
        self.assertTrue(argv_requests_help(["--help"]))
        self.assertTrue(argv_requests_help(["-h"]))
        self.assertFalse(argv_requests_help(["--", "--help"]))
        self.assertFalse(argv_requests_help(["target.py"]))
        with mock.patch.object(sys, "argv", ["tool", "--help"]):
            self.assertTrue(argv_requests_help(None))
        with mock.patch.object(sys, "argv", ["--help", "tool"]):
            self.assertFalse(argv_requests_help(None))
        with mock.patch.object(sys, "argv", ["tool", "--color=never", "--help"]):
            self.assertEqual(extract_color_preference_from_argv(None), "never")
            self.assertTrue(argv_requests_help(None))
        with mock.patch.object(sys, "argv", ["--color=never", "tool"]):
            self.assertEqual(extract_color_preference_from_argv(None), "auto")
            self.assertFalse(argv_requests_help(None))

    def test_composite_cancellation_and_interruptible_future(self) -> None:
        internal_event = threading.Event()
        external_token = ReadOnlyCancelToken(False)
        composite = CompositeCancellationToken(internal_event, external_token)
        self.assertFalse(composite.is_set())
        external_token.trigger()
        self.assertTrue(composite.is_set())

        internal_only = CompositeCancellationToken(threading.Event(), None)
        self.assertFalse(internal_only.is_set())
        internal_event.set()
        self.assertTrue(CompositeCancellationToken(internal_event, None).is_set())

        release_worker = threading.Event()
        real_sleep = time.sleep
        with ThreadPoolExecutor(max_workers=1) as executor:
            delayed = executor.submit(lambda: (release_worker.wait(timeout=2.0), 42)[1])

            def _poll_and_release(_interval: float) -> None:
                release_worker.set()
                real_sleep(0.005)

            with mock.patch("cli_runtime.time.sleep", side_effect=_poll_and_release) as mock_sleep:
                self.assertEqual(await_future_interruptibly(delayed, poll_interval=0.02), 42)
                self.assertGreaterEqual(mock_sleep.call_count, 1)
                mock_sleep.assert_called_with(0.02)

    def test_run_isolated_command_success_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            ok_exec = run_isolated_command(
                [sys.executable, "-c", "import os; print(os.environ.get('NO_COLOR'), os.environ.get('PYTHONDONTWRITEBYTECODE'))"],
                cwd=root,
                timeout_seconds=5.0,
                env={"PATH": os.environ.get("PATH", "")},
            )
            self.assertEqual((ok_exec.exit_code, ok_exec.timed_out, ok_exec.error), (0, False, None))
            self.assertEqual(ok_exec.stdout.strip(), "1 1")

            missing_exec = run_isolated_command(["/nonexistent_binary_xyz_999"], cwd=root, timeout_seconds=5.0)
            self.assertIsNone(missing_exec.exit_code)
            self.assertFalse(missing_exec.timed_out)
            self.assertIsNotNone(missing_exec.error)

            timed_exec = run_isolated_command([sys.executable, "-c", "import time; time.sleep(5)"], cwd=root, timeout_seconds=0.15)
            self.assertEqual((timed_exec.exit_code, timed_exec.timed_out), (None, True))
            self.assertIn("Timed out", timed_exec.error or "")
            self.assertLess(timed_exec.duration_seconds, 0.9)

            big_exec = run_isolated_command(
                [sys.executable, "-c", "import sys; sys.stdout.write('A' * 90000)"],
                cwd=root,
                timeout_seconds=5.0,
            )
            self.assertEqual((big_exec.exit_code, len(big_exec.stdout)), (0, 90000))

            closed_exit = run_isolated_command(
                [sys.executable, "-c", "import os, sys, time; os.close(1); os.close(2); time.sleep(0.06); sys.exit(3)"],
                cwd=root,
                timeout_seconds=5.0,
            )
            self.assertEqual((closed_exit.exit_code, closed_exit.timed_out, closed_exit.cancelled), (3, False, False))

            closed_timeout = run_isolated_command(
                [sys.executable, "-c", "import os, time; os.close(1); os.close(2); time.sleep(5)"],
                cwd=root,
                timeout_seconds=0.15,
            )
            self.assertEqual((closed_timeout.exit_code, closed_timeout.timed_out, closed_timeout.cancelled), (None, True, False))
            self.assertIn("Timed out", closed_timeout.error or "")
            self.assertLess(closed_timeout.duration_seconds, 0.9)

    def test_shared_pipe_fd_closure_and_reaping_error_branches(self) -> None:
        mock_out = mock.MagicMock()
        mock_err = mock.MagicMock()
        mock_err.close.side_effect = OSError("already closed")
        shared_module._close_process_pipes(mock.Mock(stdout=mock_out, stderr=mock_err))
        mock_out.close.assert_called_once()
        mock_err.close.assert_called_once()
        shared_module._close_process_pipes(mock.Mock(stdout=None, stderr=None))

        real_popen = subprocess.Popen
        spawned_processes: list[subprocess.Popen[bytes]] = []

        def _tracking_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
            process = real_popen(*args, **kwargs)  # type: ignore[call-overload]
            spawned_processes.append(process)
            return process

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            with mock.patch("quality_gates.shared.subprocess.Popen", side_effect=_tracking_popen):
                done_exec = run_isolated_command([sys.executable, "-c", "print('ok')"], cwd=root, timeout_seconds=5.0)
            self.assertEqual(done_exec.exit_code, 0)
            self.assertTrue(spawned_processes[0].stdout is not None and spawned_processes[0].stdout.closed)
            self.assertTrue(spawned_processes[0].stderr is not None and spawned_processes[0].stderr.closed)

            with (
                mock.patch.object(shared_module, "_drain_process_pipes", side_effect=KeyboardInterrupt("abort")),
                mock.patch.object(shared_module, "_reap_process", wraps=shared_module._reap_process) as reap_spy,
            ):
                with self.assertRaises(KeyboardInterrupt):
                    run_isolated_command([sys.executable, "-c", "print('x')"], cwd=root, timeout_seconds=5.0)
                reap_spy.assert_called_once()

            stuck_process = mock.MagicMock()
            stuck_process.wait.side_effect = subprocess.TimeoutExpired(["x"], 1.0)
            with mock.patch.object(shared_module, "terminate_subprocess_group") as term_spy:
                shared_module._reap_process(stuck_process, True)
                term_spy.assert_called_once_with(stuck_process, True)
                stuck_process.wait.assert_called_once_with(timeout=1.0)

    def test_shared_deadline_boundaries_deterministic(self) -> None:
        fake_selector = mock.MagicMock()
        fake_selector.get_map.side_effect = [{1: object()}, {}]
        fake_process = mock.MagicMock()
        fake_process.stdout.fileno.return_value = 10
        fake_process.stderr.fileno.return_value = 11
        with (
            mock.patch("quality_gates.shared.selectors.DefaultSelector", return_value=fake_selector),
            mock.patch("quality_gates.shared.os.set_blocking"),
            mock.patch.object(shared_module, "_poll_pipe_selector") as poll_spy,
            mock.patch("quality_gates.shared.time.monotonic", return_value=10.0),
        ):
            ok_drain = shared_module._drain_process_pipes(fake_process, 10.5, None)
            self.assertFalse(ok_drain.timed_out)
            poll_spy.assert_called_once()

        for now_value in (10.0, 10.5):
            timeout_selector = mock.MagicMock()
            timeout_selector.get_map.return_value = {1: object()}
            with (
                mock.patch("quality_gates.shared.selectors.DefaultSelector", return_value=timeout_selector),
                mock.patch("quality_gates.shared.os.set_blocking"),
                mock.patch.object(shared_module, "_poll_pipe_selector") as no_poll_spy,
                mock.patch("quality_gates.shared.time.monotonic", return_value=now_value),
            ):
                expired = shared_module._drain_process_pipes(fake_process, 10.0, None)
                self.assertTrue(expired.timed_out)
                no_poll_spy.assert_not_called()

        wait_process = mock.MagicMock()
        wait_process.poll.return_value = None
        wait_process.wait.return_value = 4
        with mock.patch("quality_gates.shared.time.monotonic", side_effect=[10.0, 10.0]):
            self.assertEqual(shared_module._wait_process_interruptibly(wait_process, 10.5, None), (4, False, False))
        for after_value in (10.5, 10.75):
            with mock.patch("quality_gates.shared.time.monotonic", side_effect=[10.0, after_value]):
                self.assertEqual(shared_module._wait_process_interruptibly(wait_process, 10.5, None), (None, True, False))

    def test_shared_pipe_read_config_defaults_and_atomic_write_cleanup(self) -> None:
        self.assertEqual(
            shared_module._drain_process_pipes(mock.Mock(stdout=None, stderr=mock.Mock()), 10.0, None),
            shared_module._PipeDrainOutcome(b"", b"", False, False),
        )
        chunk_buffer = shared_module._BoundedPipeBuffer(16)
        with mock.patch("quality_gates.shared.os.read", side_effect=BlockingIOError):
            self.assertIs(shared_module._read_pipe_chunk(9, chunk_buffer), True)
        with mock.patch("quality_gates.shared.os.read", side_effect=OSError(errno.EIO, "eio")):
            self.assertIs(shared_module._read_pipe_chunk(9, chunk_buffer), False)
        with mock.patch("quality_gates.shared.os.read", side_effect=OSError(errno.EBADF, "ebadf")):
            self.assertIs(shared_module._read_pipe_chunk(9, chunk_buffer), False)
        with mock.patch("quality_gates.shared.os.read", side_effect=OSError(errno.EACCES, "denied")):
            with self.assertRaises(OSError):
                shared_module._read_pipe_chunk(9, chunk_buffer)
        with mock.patch("quality_gates.shared.os.read", return_value=b"0123456789abcdefXYZ"):
            self.assertIs(shared_module._read_pipe_chunk(9, chunk_buffer), True)
        self.assertEqual(bytes(chunk_buffer.captured), b"0123456789abcdef")
        self.assertTrue(chunk_buffer.truncated)

        self.assertEqual(shared_module._parse_optional_config_string({}, "python", "auto"), "auto")
        self.assertEqual(shared_module._parse_optional_config_string({"python": None}, "python", "fallback"), "fallback")

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target_file = root / "atomic_fail.txt"
            target_file.write_text("original\n", encoding="utf-8")
            with mock.patch("quality_gates.shared.os.replace", side_effect=OSError(errno.ENOSPC, "no space")):
                with self.assertRaises(OSError):
                    atomic_write_text(target_file, "corrupted\n")
            self.assertEqual(target_file.read_text(encoding="utf-8"), "original\n")
            self.assertEqual(list(root.glob("*.tmp")), [])
            with (
                mock.patch("quality_gates.shared.os.replace", side_effect=OSError("replace fail")),
                mock.patch.object(Path, "unlink", side_effect=OSError("unlink fail")),
            ):
                with self.assertRaisesRegex(OSError, "replace fail"):
                    atomic_write_text(target_file, "again\n")

    def test_run_isolated_command_cancellation_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            pre_cancelled = run_isolated_command(
                [sys.executable, "-c", "print('never')"],
                cwd=root,
                timeout_seconds=5.0,
                cancel_event=ReadOnlyCancelToken(True),
            )
            self.assertTrue(pre_cancelled.cancelled)
            self.assertEqual(pre_cancelled.error, "Cancelled")

            mid_cancel = threading.Event()
            timer = threading.Timer(0.2, mid_cancel.set)
            timer.start()
            start_ts = time.monotonic()
            try:
                cancelled_exec = run_isolated_command(
                    [sys.executable, "-c", "import os, time; os.close(1); os.close(2); time.sleep(5)"],
                    cwd=root,
                    timeout_seconds=5.0,
                    cancel_event=mid_cancel,
                )
            finally:
                timer.cancel()
            self.assertTrue(cancelled_exec.cancelled)
            self.assertLess(time.monotonic() - start_ts, 1.5)

            drain_cancel = threading.Event()
            drain_timer = threading.Timer(0.15, drain_cancel.set)
            drain_timer.start()
            try:
                drain_cancelled = run_isolated_command(
                    [sys.executable, "-c", "import time; time.sleep(5)"],
                    cwd=root,
                    timeout_seconds=5.0,
                    cancel_event=drain_cancel,
                )
            finally:
                drain_timer.cancel()
            self.assertTrue(drain_cancelled.cancelled)
            self.assertEqual(drain_cancelled.error, "Cancelled")

    def test_process_group_reaping_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            pidfile = root / "gc.pid"
            reaper_script = root / "early_exit.sh"
            reaper_script.write_text(f"#!/bin/sh\n/bin/sleep 10 &\nprintf '%s' \"$!\" > '{pidfile}'\nexit 0\n", encoding="utf-8")
            os.chmod(reaper_script, 0o755)
            early_timeout = run_isolated_command([str(reaper_script)], cwd=root, timeout_seconds=1.0)
            self.assertTrue(early_timeout.timed_out)
            self.assertTrue(pidfile.exists())
            grandchild_pid = int(pidfile.read_text(encoding="utf-8").strip())
            time.sleep(0.05)
            with self.assertRaises(ProcessLookupError):
                os.kill(grandchild_pid, 0)

            single_process = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                with mock.patch.object(os, "killpg") as mock_single_killpg:
                    terminate_subprocess_group(single_process, use_process_group=False)
                    mock_single_killpg.assert_not_called()
                single_process.wait(timeout=2.0)
                self.assertIsNotNone(single_process.poll())
            finally:
                if single_process.stdout:
                    single_process.stdout.close()
                if single_process.stderr:
                    single_process.stderr.close()

            with mock.patch.object(os, "killpg") as mock_killpg:
                for bad_pid in (None, 0, -5):
                    terminate_subprocess_group(mock.MagicMock(pid=bad_pid), use_process_group=True)
                mock_killpg.assert_not_called()

            with mock.patch.object(os, "killpg", side_effect=ProcessLookupError):
                self.assertFalse(is_process_group_alive(999999))
            with mock.patch.object(os, "killpg", side_effect=PermissionError):
                self.assertTrue(is_process_group_alive(999999))
            with mock.patch.object(os, "killpg", return_value=None) as mock_probe_pg:
                self.assertTrue(is_process_group_alive(12345))
                mock_probe_pg.assert_called_once_with(12345, 0)

    def test_signal_guards_and_cancel_event_propagation(self) -> None:
        self.assertEqual(run_cli_with_signal_guards(lambda: 0), 0)
        self.assertEqual(run_cli_with_signal_guards(lambda: 2), 2)
        self.assertEqual(run_cli_with_signal_guards(lambda: (_ for _ in ()).throw(SystemExit(0))), 0)
        self.assertEqual(run_cli_with_signal_guards(lambda: (_ for _ in ()).throw(SystemExit(None))), 0)
        self.assertEqual(run_cli_with_signal_guards(lambda: (_ for _ in ()).throw(SystemExit(2))), 2)
        self.assertEqual(run_cli_with_signal_guards(lambda: (_ for _ in ()).throw(SystemExit("boom"))), 1)
        self.assertEqual(run_cli_with_signal_guards(lambda: (_ for _ in ()).throw(KeyboardInterrupt())), 130)

        captured_tokens: list[threading.Event] = []

        def _capture_and_sigterm(cancel_event: threading.Event) -> int:
            captured_tokens.append(cancel_event)
            os.kill(os.getpid(), signal.SIGTERM)
            return 0

        original_sigterm = signal.getsignal(signal.SIGTERM)
        self.assertEqual(run_cli_with_cancel_guards(_capture_and_sigterm), 143)
        self.assertEqual(signal.getsignal(signal.SIGTERM), original_sigterm)
        self.assertTrue(captured_tokens[0].is_set())

        with inject_broken_pipe():
            self.assertEqual(run_cli_with_signal_guards(lambda: (_ for _ in ()).throw(SystemExit(0))), 141)
            self.assertEqual(run_cli_with_signal_guards(lambda: (_ for _ in ()).throw(SystemExit(2))), 2)
            self.assertEqual(run_cli_with_signal_guards(lambda: 0), 141)

        with mock.patch.object(signal, "signal", side_effect=ValueError("not main thread")) as mock_sig:
            self.assertEqual(run_cli_with_signal_guards(lambda: 7), 7)
            self.assertEqual(mock_sig.call_count, 1)

    def test_gate_config_python_resolution_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self.assertEqual(load_gate_config(root).target_python, "auto")
            self.assertEqual(resolve_target_python(root, requested="/custom/py"), "/custom/py")
            self.assertEqual(resolve_target_python(root, requested="auto"), sys.executable)

            make_script(root / ".venv" / "bin", "python", "print('no-x')\n", executable=False)
            self.assertEqual(resolve_target_python(root, requested="auto"), sys.executable)
            venv_py = make_script(root / ".venv" / "bin", "python", "print('ok')\n", executable=True)
            self.assertEqual(resolve_target_python(root, requested="auto"), str(venv_py))

            (root / ".quality-gates.json").write_text("{}", encoding="utf-8")
            empty_config = load_gate_config(root)
            self.assertEqual((empty_config.target_python, empty_config.source_paths), ("auto", ()))
            self.assertEqual(empty_config.test_command, GateConfig().test_command)
            self.assertEqual(empty_config.exclude_globs, GateConfig().exclude_globs)
            self.assertIsNone(empty_config.baseline_path)

            rel_py = make_script(root / "bin", "py39", "print('ok')\n")
            (root / ".quality-gates.json").write_text(
                json.dumps(
                    {
                        "python": "bin/py39",
                        "source_paths": ["src"],
                        "test_command": ["-m", "unittest"],
                        "exclude_globs": ["*.bak"],
                        "baseline_path": "base.json",
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_gate_config(root)
            self.assertEqual(loaded.target_python, "bin/py39")
            self.assertEqual(loaded.source_paths, ("src",))
            self.assertEqual(loaded.test_command, ("-m", "unittest"))
            self.assertEqual(loaded.exclude_globs, ("*.bak",))
            self.assertEqual(loaded.baseline_path, "base.json")
            self.assertEqual(resolve_target_python(root, requested="auto"), str(rel_py))

            (root / ".quality-gates.json").write_text(json.dumps({"python": "python3.9"}), encoding="utf-8")
            self.assertEqual(resolve_target_python(root, requested="auto"), "python3.9")

            for bad_payload, expected_exc in (
                ({"test_command": "pytest"}, ValueError),
                ({"test_command": []}, ValueError),
                ({"python": 123}, TypeError),
                ([], TypeError),
            ):
                (root / ".quality-gates.json").write_text(json.dumps(bad_payload), encoding="utf-8")
                with self.assertRaises(expected_exc):
                    load_gate_config(root)

            out_file = root / "nested" / "atomic.txt"
            atomic_write_text(out_file, "hello world\n")
            self.assertEqual(out_file.read_text(encoding="utf-8"), "hello world\n")

            dir_repo = root / "dir_cfg_repo"
            (dir_repo / ".quality-gates.json").mkdir(parents=True)
            with self.assertRaises(ValueError):
                load_gate_config(dir_repo)

    def test_r5_runtime_terminal_sanitizer_and_sanitizing_parser(self) -> None:
        self.assertEqual(strip_terminal_escapes(""), "")
        self.assertEqual(strip_terminal_escapes("plain text"), "plain text")
        self.assertEqual(strip_terminal_escapes("\x1bcRESET"), "RESET")
        self.assertEqual(strip_terminal_escapes("\x1b7\x1b8OK"), "OK")
        self.assertEqual(strip_terminal_escapes("\x1b[31\x00mRED\x1b[0\x00m"), "RED")
        self.assertEqual(strip_terminal_escapes("\x1b_Gf=24;KITTY\x1b\\OK"), "OK")
        self.assertEqual(strip_terminal_escapes("\x9fAPC\x9c\x9ePM\x9c\x98SOS\x9c\x8dOK"), "OK")
        self.assertEqual(strip_terminal_escapes("\x1b\x1b[31mcFORGED"), "FORGED")
        self.assertEqual(strip_terminal_escapes("\x1b]0;title\x1b"), "")
        deep_nested = ("\x1b[" * 18) + ("31m" * 18) + "TAIL"
        stripped_deep = strip_terminal_escapes(deep_nested)
        self.assertNotIn("\x1b", stripped_deep)
        self.assertTrue(stripped_deep.endswith("TAIL"))
        self.assertEqual(strip_format_characters(""), "")
        self.assertEqual(strip_format_characters("a\u202eb\u200bc"), "abc")
        self.assertEqual(sanitize_terminal_text(""), "")
        sanitized_full = sanitize_terminal_text("  \x1b]52;c;abc\x07\udcff\u202ea\u2028b\u2029c\r\n ")
        self.assertEqual(sanitized_full, "\ufffda b c")
        self.assertEqual(len(sanitized_full.splitlines()), 1)

        parser = SanitizingArgumentParser(prog="demo\x1b[31m")
        err_stream = DummyStream(False)
        with mock.patch("sys.stderr", err_stream), self.assertRaises(SystemExit) as exit_info:
            parser.error("bad flag\x1b]52;c;U1dORUQ=\x07\u202e\u2028NEXT")
        self.assertEqual(exit_info.exception.code, 2)
        self.assertNotIn("\x1b", err_stream.getvalue())
        self.assertNotIn("\u202e", err_stream.getvalue())
        self.assertNotIn("\u2028", err_stream.getvalue())
        self.assertIn("demo: error: bad flag NEXT", err_stream.getvalue())

    def test_r5_path_confinement_and_bak_quarantine(self) -> None:
        self.assertEqual(DEFAULT_MAX_OUTPUT_BYTES, 4 * 1024 * 1024)
        self.assertTrue(is_quarantined_bak_path("old.py.bak"))
        self.assertTrue(is_quarantined_bak_path("OLD.PY.BAK"))
        self.assertTrue(is_quarantined_bak_path("archive.bak/mod.py"))
        self.assertFalse(is_quarantined_bak_path("src/mod.py"))

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            repo = base / "repo"
            outside = base / "outside"
            (repo / "src").mkdir(parents=True)
            outside.mkdir()
            (outside / "secret.txt").write_text("SECRET\n", encoding="utf-8")
            inside_file = repo / "src" / "ok.py"
            inside_file.write_text("x = 1\n", encoding="utf-8")
            (repo / "linkdir").symlink_to(outside)
            bak_file = repo / "hidden.py.bak"
            bak_file.write_text("x = 2\n", encoding="utf-8")
            link_to_bak = repo / "src" / "sym.py"
            link_to_bak.symlink_to(bak_file)
            self.assertTrue(is_quarantined_bak_path(link_to_bak))

            self.assertEqual(resolve_confined_path(repo, "src/./ok.py"), inside_file.resolve())
            self.assertEqual(resolve_confined_path(repo, inside_file), inside_file.resolve())
            self.assertEqual(resolve_confined_path(repo.resolve(), inside_file), inside_file.resolve())
            self.assertEqual(resolve_confined_path(repo, "src/../src/ok.py"), inside_file.resolve())
            for bad_path in ("", "bad\x00path", "../outside/secret.txt", "src/../../outside/secret.txt", str(outside / "secret.txt"), "linkdir/secret.txt"):
                with self.assertRaises(ValueError, msg=f"bad_path={bad_path!r}"):
                    resolve_confined_path(repo, bad_path, reject_symlinks=True)
            with self.assertRaises(ValueError):
                resolve_confined_path(repo, "linkdir/secret.txt", reject_symlinks=False)

    def test_r5_gate_config_confinement_atomic_write_and_pipe_cap(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            repo = base / "repo"
            outside = base / "outside"
            repo.mkdir()
            outside.mkdir()
            (outside / "secret.txt").write_text("SECRET\n", encoding="utf-8")
            (repo / "linkdir").symlink_to(outside)
            sym_target = repo / "sym_target.txt"
            sym_target.symlink_to(outside / "secret.txt")

            (repo / ".quality-gates.json").write_text(json.dumps({"exclude_globs": ["gen/**"]}), encoding="utf-8")
            self.assertIn("*.bak", load_gate_config(repo).exclude_globs)
            for invalid_config in (
                {"source_paths": ["../outside"]},
                {"source_paths": ["archive.bak/mod.py"]},
                {"baseline_path": "../outside/victim.json"},
                {"baseline_path": "linkdir/escaped.json"},
                {"baseline_path": "base.json.bak"},
            ):
                (repo / ".quality-gates.json").write_text(json.dumps(invalid_config), encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"config={invalid_config!r}"):
                    load_gate_config(repo)

            symlink_config_repo = base / "symlink_config_repo"
            symlink_config_repo.mkdir()
            (symlink_config_repo / ".quality-gates.json").symlink_to(outside / "secret.txt")
            with self.assertRaises(ValueError):
                load_gate_config(symlink_config_repo)

            for args in ((sym_target, None), (repo / "linkdir" / "escaped.json", repo), (Path("bad\x00file"), None)):
                with self.assertRaises(ValueError):
                    atomic_write_text(args[0], "nope\n", allowed_root=args[1])

            capped = run_isolated_command(
                [sys.executable, "-c", "import sys; c=b'A'*4096\nfor _ in range(40): sys.stdout.buffer.write(c)"],
                cwd=repo,
                timeout_seconds=5.0,
                max_output_bytes=8192,
            )
            self.assertEqual((capped.exit_code, len(capped.stdout), capped.truncated), (0, 8192, True))
            uncapped = run_isolated_command([sys.executable, "-c", "print('tiny')"], cwd=repo, timeout_seconds=5.0, max_output_bytes=0)
            self.assertEqual((uncapped.exit_code, uncapped.truncated), (0, False))


if __name__ == "__main__":
    unittest.main()
