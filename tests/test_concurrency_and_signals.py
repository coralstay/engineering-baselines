# ---
# title: test-concurrency-and-signals
# description: 동시성(TOCTOU · 유계 병렬 · 파이프 교착) · 멀티워커 시그널 취소(cli-audit/mut-audit) · PTY fd 누수 · CLI 경계 회귀 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] TOCTOU 경합, 유계 병렬 실행 결정론, 이중 파이프 교착, cli-audit --jobs > 1 및 mut-audit --workers > 1
#   SIGTERM/SIGINT 즉시 취소, PTY 부분 할당 fd 누수 차단, ReDoS 선형성, CLI 인자 경계를 상시 검증한다.
#   참고 도서: 데이터 중심 어플리케이션 설계(Ch.8), Code Complete 2(Ch.8), Efficient Linux at the Command Line.
#   참고 표준: POSIX.1-2024 Signal Cancellation, CWE-367, CWE-1333, AE-07, AE-08.
# [동작] 입력: 동시 스레드, 멀티워커 CLI 서브프로세스, POSIX SIGINT/SIGTERM, PTY/경계 인자 시나리오 →
#   처리: 무크래시·결정론·즉시 취소(< 2.5s, 130/143)·고아 미존재·fd EBADF·exit 2 무트레이스백 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_concurrency_and_signals.py -v`, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX 시그널과 PTY 할당을 전제로 동작한다.

from __future__ import annotations

import errno
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from cli_audit import (
    AuditConfig,
    ContractAuditor,
    IncrementalEscapeScanner,
    JsonReportRenderer,
    PathExecutableResolver,
    ProbeRequest,
    SubprocessProber,
    evaluate_help_outcome,
    find_terminal_escapes,
)
from cli_audit import probe as cli_audit_probe
from quality_gates.fault_harness import inject_subprocess_chaos, send_socket_short_read
from tests.support import (
    ARCH_FITNESS_SCRIPT,
    CLI_AUDIT_SCRIPT,
    MUT_AUDIT_SCRIPT,
    cleanup_subprocess,
    make_script,
    run_tool,
    wait_for_pidfile,
)


class ConcurrencyAndSignalRegressionTests(unittest.TestCase):
    """TOCTOU races, bounded concurrency, PTY lifecycle, signal cancellation, and CLI error boundaries."""

    def test_ct1_resolve_exec_toctou_race_never_crashes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "flaky-cli"
            stop_event = threading.Event()

            def _flipper() -> None:
                step = 0
                while not stop_event.is_set():
                    try:
                        if target.is_symlink() or target.is_file():
                            target.unlink()
                        elif target.is_dir():
                            target.rmdir()
                        mode_pick = step % 4
                        if mode_pick == 0:
                            make_script(root, "flaky-cli", "import sys\nprint('Usage: ok')\nsys.exit(0 if '--help' in sys.argv else 2)\n")
                        elif mode_pick == 1:
                            target.symlink_to(root / "missing-target")
                        elif mode_pick == 2:
                            target.mkdir()
                        else:
                            make_script(root, "flaky-cli", "print('no x')\n", executable=False)
                    except OSError:
                        pass
                    step += 1
                    time.sleep(0.002)

            flipper_thread = threading.Thread(target=_flipper, daemon=True)
            flipper_thread.start()
            auditor = ContractAuditor(PathExecutableResolver(), SubprocessProber())
            try:
                for _ in range(15):
                    report = auditor.audit_target(str(target), AuditConfig(timeout_seconds=1.0, use_pty_for_no_color=False))
                    self.assertIn(report.verdict, ("PASS", "WARN", "FAIL"))
                    self.assertEqual(len(report.checks), 5)
            finally:
                stop_event.set()
                flipper_thread.join(timeout=2.0)

    def test_ct2_bounded_concurrency_and_ct3_dual_stream_pipe_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            targets = [
                str(
                    make_script(
                        root,
                        f"worker-cli-{index}",
                        f"import sys\nif '--help' in sys.argv: print('Usage: w{index}'); sys.exit(0)\n"
                        f"if '--version' in sys.argv: print('1.0.{index}'); sys.exit(0)\nsys.exit(2)\n",
                    )
                )
                for index in range(6)
            ]
            auditor = ContractAuditor(PathExecutableResolver(), SubprocessProber())
            serial = auditor.audit_many(targets, AuditConfig(jobs=1, strict=True), base_env=dict(os.environ))
            parallel = auditor.audit_many(targets, AuditConfig(jobs=4, strict=True), base_env=dict(os.environ))
            self.assertEqual(JsonReportRenderer().render(serial), JsonReportRenderer().render(parallel))

            stderr_first = make_script(
                root,
                "stderr-first",
                "import sys\nsys.stderr.buffer.write(b'E' * 262144)\nsys.stderr.buffer.flush()\n"
                "sys.stdout.buffer.write(b'Usage: big\\n' + b'O' * 262144)\nsys.exit(0)\n",
            )
            outcome = SubprocessProber().probe(ProbeRequest(str(stderr_first), ("--help",), timeout_seconds=5.0))
            self.assertEqual((outcome.exit_code, len(outcome.stderr)), (0, 262144))
            self.assertIn("Usage: big", outcome.stdout)

            sock_server, sock_client = socket.socketpair()
            try:
                sender = threading.Thread(
                    target=send_socket_short_read,
                    args=(sock_client, b"\x00\x00\x00\x04PING"),
                    kwargs={"split_at": 4, "delay_seconds": 0.02},
                )
                sender.start()
                first_chunk = sock_server.recv(64)
                second_chunk = sock_server.recv(64)
                sender.join(timeout=2.0)
                self.assertEqual((first_chunk, second_chunk), (b"\x00\x00\x00\x04", b"PING"))
            finally:
                sock_server.close()
                sock_client.close()

    def _assert_jobs_gt_1_signal_cancels(
        self,
        sig: signal.Signals,
        expected_exit_code: int,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            pidfile_a = root / "p1.pid"
            pidfile_b = root / "p2.pid"
            hang_a = inject_subprocess_chaos(root, "hang-a", "orphan_child", pidfile_path=pidfile_a)
            hang_b = inject_subprocess_chaos(root, "hang-b", "orphan_child", pidfile_path=pidfile_b)
            audit_process = subprocess.Popen(
                [sys.executable, "-B", str(CLI_AUDIT_SCRIPT), str(hang_a), str(hang_b), "--jobs", "2", "--timeout", "8"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                pid_a = wait_for_pidfile(pidfile_a, timeout_seconds=5.0)
                pid_b = wait_for_pidfile(pidfile_b, timeout_seconds=5.0)
                self.assertIsNotNone(pid_a)
                self.assertIsNotNone(pid_b)
                assert pid_a is not None and pid_b is not None
                kill_start = time.monotonic()
                audit_process.send_signal(sig)
                _, stderr_text = audit_process.communicate(timeout=3.0)
                self.assertLess(time.monotonic() - kill_start, 2.5)
                self.assertEqual(audit_process.returncode, expected_exit_code, msg=stderr_text)
                self.assertNotIn("Traceback", stderr_text)
            finally:
                cleanup_subprocess(audit_process)
            time.sleep(0.1)
            for orphan_pid in (pid_a, pid_b):
                with self.assertRaises(ProcessLookupError):
                    os.kill(orphan_pid, 0)

    def test_r1_cli_audit_jobs_gt_1_and_r2_mut_audit_workers_gt_1_cancel_immediately(self) -> None:
        self._assert_jobs_gt_1_signal_cancels(signal.SIGTERM, 143)
        self._assert_jobs_gt_1_signal_cancels(signal.SIGINT, 130)

        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir).resolve()
            marker_dir = repo / "markers"
            marker_dir.mkdir()
            (repo / "slow_mod.py").write_text(
                "def check(value: int) -> bool:\n    return value > 0 and value < 10\n",
                encoding="utf-8",
            )
            (repo / "tests").mkdir()
            (repo / "tests" / "test_slow.py").write_text(
                "import os, time, unittest\nfrom pathlib import Path\nfrom slow_mod import check\n"
                "class SlowTest(unittest.TestCase):\n"
                "    def test_slow(self):\n"
                f"        marker_dir = Path({str(marker_dir)!r})\n"
                "        if os.path.realpath(os.getcwd()) != str(marker_dir.parent):\n"
                "            shadow_base = marker_dir / 'shadow_baseline_done'\n"
                "            if not shadow_base.exists():\n"
                "                shadow_base.write_text('ok', encoding='utf-8')\n"
                "                self.assertTrue(check(5))\n"
                "                return\n"
                "            (marker_dir / f'w_{os.getpid()}').write_text(str(os.getpid()), encoding='utf-8')\n"
                "            time.sleep(8)\n"
                "        self.assertTrue(check(5))\n",
                encoding="utf-8",
            )
            mut_process = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    str(MUT_AUDIT_SCRIPT),
                    "--repo-root",
                    str(repo),
                    "--workers",
                    "2",
                    "--no-coverage-guided",
                    "--timeout",
                    "10",
                    "slow_mod.py",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while len(list(marker_dir.glob("w_*"))) < 2 and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertGreaterEqual(len(list(marker_dir.glob("w_*"))), 2, msg="mut-audit workers never entered mutant loop")
                kill_start = time.monotonic()
                mut_process.send_signal(signal.SIGTERM)
                _, stderr_text = mut_process.communicate(timeout=3.0)
                self.assertLess(time.monotonic() - kill_start, 2.5)
                self.assertEqual(mut_process.returncode, 143, msg=stderr_text)
                self.assertNotIn("Traceback", stderr_text)
            finally:
                cleanup_subprocess(mut_process)

    def test_r1_pty_reliability_fd_leak_and_redos_scaling(self) -> None:
        start_cpu = time.process_time()
        self.assertEqual(len(find_terminal_escapes("\x90" * 8000)), 8000)
        scanner_9d = IncrementalEscapeScanner()
        self.assertEqual(scanner_9d.feed(b"\x9d" * 8000) + scanner_9d.finish(), 0)
        scanner_90 = IncrementalEscapeScanner()
        self.assertEqual(scanner_90.feed(b"\x90" * 8000) + scanner_90.finish(), 0)
        self.assertLess(time.process_time() - start_cpu, 0.25)

        opened_fds: list[int] = []
        original_open = cli_audit_probe._open_raw_pty
        call_count = 0

        def _flaky_open() -> tuple[int, int]:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                pair = original_open()
                opened_fds.extend(pair)
                return pair
            raise OSError(errno.EMFILE, "Too many open files")

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            echo_cli = make_script(root, "echo-cli", "print('Usage: echo-cli')\n")
            with mock.patch.object(cli_audit_probe, "_open_raw_pty", side_effect=_flaky_open):
                outcome = SubprocessProber().probe(ProbeRequest(str(echo_cli), ("--help",), timeout_seconds=2.0, use_pty=True))
            self.assertEqual(outcome.exit_code, 0)
            for fd_num in opened_fds:
                with self.assertRaises(OSError) as stat_err:
                    os.fstat(fd_num)
                self.assertEqual(stat_err.exception.errno, errno.EBADF)

            benign = make_script(root, "benign-help", "import sys\nprint('Usage: exit 101 if worker panicked at startup')\nsys.exit(0)\n")
            benign_outcome = SubprocessProber().probe(ProbeRequest(str(benign), ("--help",), timeout_seconds=2.0))
            self.assertEqual(evaluate_help_outcome(benign_outcome).status, "PASS")

    def test_r1_color_never_ae08_help_and_cli_error_boundaries(self) -> None:
        force_env: dict[str, str | None] = {"FORCE_COLOR": "1", "NO_COLOR": None, "PYTHON_COLORS": None}
        for script in (CLI_AUDIT_SCRIPT, MUT_AUDIT_SCRIPT, ARCH_FITNESS_SCRIPT):
            help_run = run_tool(script, ["--color=never", "--help"], env_override=force_env)
            self.assertEqual(help_run.returncode, 0)
            self.assertNotIn("\x1b[", help_run.stdout)
            self.assertIn("Examples:", "\n".join(help_run.stdout.splitlines()[:20]))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            ok_py = root / "ok.py"
            ok_py.write_text("from __future__ import annotations\ndef add(left: int, right: int) -> int:\n    return left + right\n", encoding="utf-8")
            bad_json = root / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            for args in (
                ["--baseline", str(bad_json), str(ok_py)],
                [str(root / "does_not_exist.py")],
                ["--max-cc", "0", str(ok_py)],
                ["--max-fan-out", "-1", str(ok_py)],
                ["--target-python", "not-a-ver", str(ok_py)],
            ):
                fit_run = run_tool(ARCH_FITNESS_SCRIPT, args)
                self.assertEqual(fit_run.returncode, 2, msg=fit_run.stderr)
                self.assertNotIn("Traceback", fit_run.stderr)

            (root / "tests").mkdir()
            (root / "tests" / "test_ok.py").write_text("import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n", encoding="utf-8")
            for args in (
                ["--repo-root", str(root), "--min-score", "nan", "ok.py"],
                ["--repo-root", str(root), "--max-mutants", "0", "ok.py"],
                ["--repo-root", str(root), "--timeout", "nan", "ok.py"],
                ["--repo-root", str(root), "--test-cmd", "   ", "ok.py"],
            ):
                mut_run = run_tool(MUT_AUDIT_SCRIPT, args)
                self.assertEqual(mut_run.returncode, 2, msg=mut_run.stderr)
                self.assertNotIn("Traceback", mut_run.stderr)


if __name__ == "__main__":
    unittest.main()
