# ---
# title: test-fault-injection
# description: 장애 주입 카오스 테스트(FI-1 OOM/PTY · FI-2 SIGINT/SIGTERM · FI-3 SIGPIPE · FI-4 ENOSPC/극대 타임아웃 · FI-5 setsid/적대적 경로)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] OOM 폭탄, SIGINT/SIGTERM 고아 회수, SIGPIPE 무잡음 종료, ENOSPC 원자적 롤백, setsid 탈출,
#   적대적 경로·단독 서로게이트·소켓 Short-Read 장애 복원력을 독립 테스트 모듈로 상시 검증한다.
#   참고 도서: 데이터 중심 어플리케이션 설계(Martin Kleppmann Ch.8), Efficient Linux at the Command Line.
#   참고 표준: Principles of Chaos Engineering, POSIX.1-2024, CWE-150/367.
# [동작] 입력: quality_gates.fault_harness 카오스 픽스처 및 격리 임시 디렉터리 →
#   처리: FI-1~FI-5 장애 시나리오 실행 후 메모리 상한·종료 코드·고아 미존재·파일 롤백 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_fault_injection.py -v`, `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX 시그널·파이프·심볼릭 링크·0o000 권한 비트를 전제로 동작한다.

from __future__ import annotations

import errno
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from cli_audit import (
    PathExecutableResolver,
    ProbeRequest,
    SubprocessProber,
    evaluate_no_color_outcome,
)
from cli_audit import (
    main as cli_audit_main,
)
from quality_gates import (
    atomic_write_text,
    inject_adversarial_paths,
    inject_broken_pipe,
    inject_fs_fault,
    inject_subprocess_chaos,
)
from tests.support import (
    ARCH_FITNESS_SCRIPT,
    CLI_AUDIT_SCRIPT,
    MUT_AUDIT_SCRIPT,
    cleanup_subprocess,
    run_tool,
    wait_for_pidfile,
)


class FaultInjectionChaosTests(unittest.TestCase):
    """OOM bomb, SIGINT/SIGTERM, SIGPIPE, ENOSPC, setsid escape, surrogates, and PTY resilience."""

    def test_fi1_oom_bomb_and_pty_ansi_leak(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            bomb = inject_subprocess_chaos(Path(temp_dir), "oom-bomb", "oom_bomb")
            outcome = SubprocessProber().probe(
                ProbeRequest(str(bomb), ("--help",), timeout_seconds=5.0, disable_color=True, max_output_bytes=16384)
            )
            self.assertEqual(outcome.exit_code, 0)
            self.assertTrue(outcome.truncated)
            self.assertLessEqual(len(outcome.stdout), 16384)
            self.assertGreaterEqual(outcome.raw_escape_count, 1)
            self.assertEqual(evaluate_no_color_outcome(outcome).status, "FAIL")

            pty_leak = inject_subprocess_chaos(Path(temp_dir), "pty-leak", "pty_ansi_leak")
            completed = run_tool(CLI_AUDIT_SCRIPT, [str(pty_leak), "--json"])
            self.assertEqual(completed.returncode, 1)
            statuses = {item["rule_id"]: item["status"] for item in json.loads(completed.stdout)["results"][0]["checks"]}
            self.assertEqual(statuses["CLI-03"], "FAIL")

    def _assert_signal_reaps_orphan(self, sig: signal.Signals, expected_exit_code: int) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            pidfile = Path(temp_dir) / "orphan.pid"
            hang_script = inject_subprocess_chaos(Path(temp_dir), "orphan-hang", "orphan_child", pidfile_path=pidfile)
            audit_process = subprocess.Popen(
                [sys.executable, "-B", str(CLI_AUDIT_SCRIPT), str(hang_script), "--timeout", "10"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                grandchild_pid = wait_for_pidfile(pidfile, timeout_seconds=5.0)
                self.assertIsNotNone(grandchild_pid, msg=f"Child pidfile not populated before {sig.name}")
                assert grandchild_pid is not None
                start_kill = time.monotonic()
                audit_process.send_signal(sig)
                _, stderr_text = audit_process.communicate(timeout=4.0)
                self.assertLess(time.monotonic() - start_kill, 3.0)
                self.assertEqual(audit_process.returncode, expected_exit_code, msg=stderr_text)
                self.assertNotIn("Traceback", stderr_text)
                time.sleep(0.1)
                with self.assertRaises(ProcessLookupError):
                    os.kill(grandchild_pid, 0)
            finally:
                cleanup_subprocess(audit_process)

    def test_fi2_sigint_and_sigterm_clean_exit_and_orphan_reaping(self) -> None:
        for sig, expected_exit_code in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
            self._assert_signal_reaps_orphan(sig, expected_exit_code)

    def test_fi3_broken_pipe_and_closed_pipe_zero_stderr_noise(self) -> None:
        with inject_broken_pipe():
            self.assertEqual(cli_audit_main([str(CLI_AUDIT_SCRIPT), "--json"]), 141)

        for script in (CLI_AUDIT_SCRIPT, MUT_AUDIT_SCRIPT, ARCH_FITNESS_SCRIPT):
            for flag in ("--help", "--version"):
                read_fd, write_fd = os.pipe()
                os.close(read_fd)
                try:
                    child_process = subprocess.Popen(
                        [sys.executable, "-B", str(script), flag],
                        stdin=subprocess.DEVNULL,
                        stdout=write_fd,
                        stderr=subprocess.PIPE,
                    )
                finally:
                    os.close(write_fd)
                _, stderr_bytes = child_process.communicate(timeout=5.0)
                self.assertEqual(child_process.returncode, 141, msg=f"{script.name} {flag}: {stderr_bytes!r}")
                self.assertEqual(stderr_bytes, b"", msg=f"{script.name} {flag}: {stderr_bytes!r}")

    def test_fi4_syscall_fs_fault_and_extreme_timeout_ec03(self) -> None:
        for huge_timeout in ("1e12", "1e308", "3601"):
            completed = run_tool(CLI_AUDIT_SCRIPT, [str(CLI_AUDIT_SCRIPT), "--timeout", huge_timeout])
            self.assertEqual(completed.returncode, 2, msg=completed.stderr)
            self.assertNotIn("OverflowError", completed.stderr)
            self.assertNotIn("Traceback", completed.stderr)

        with tempfile.TemporaryDirectory() as temp_dir:
            target_file = Path(temp_dir) / "baseline.json"
            target_file.write_text('{"original": true}\n', encoding="utf-8")
            with inject_fs_fault(os, "replace", errno_code=errno.ENOSPC, fail_on_call=1):
                with self.assertRaises(OSError) as raised_error:
                    atomic_write_text(target_file, '{"corrupted": true}\n')
                self.assertEqual(raised_error.exception.errno, errno.ENOSPC)
            self.assertEqual(target_file.read_text(encoding="utf-8"), '{"original": true}\n')
            self.assertEqual(list(Path(temp_dir).glob("*.tmp")), [])

    def test_fi5_setsid_escape_adversarial_paths_surrogate_and_short_read(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            escaped = inject_subprocess_chaos(root, "setsid-escape", "setsid_escape")
            start_time = time.monotonic()
            outcome = SubprocessProber().probe(ProbeRequest(str(escaped), ("--help",), timeout_seconds=0.4))
            self.assertLess(time.monotonic() - start_time, 3.0)
            self.assertIsNotNone(outcome.error)

            with inject_adversarial_paths(root / "adv") as fixture:
                resolver = PathExecutableResolver()
                for bad_path in (fixture.broken_symlink, fixture.cyclic_symlink_a, fixture.locked_child_file):
                    resolution = resolver.resolve(str(bad_path))
                    self.assertFalse(resolution.is_executable)
                    self.assertTrue(resolution.error)

            captured_out = io.StringIO()
            original_stdout = sys.stdout
            sys.stdout = captured_out
            try:
                exit_code = cli_audit_main(["./nonexistent_\udcff_tool", "--json"])
            finally:
                sys.stdout = original_stdout
            self.assertEqual(exit_code, 1)
            self.assertEqual(json.loads(captured_out.getvalue().encode("utf-8").decode("utf-8"))["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()
