# ---
# title: test-quality-gates-harness-unit
# description: quality_gates/__init__.py PEP 562 지연 파사드 및 quality_gates/fault_harness.py 전 경계 고살상률 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] quality_gates/__init__.py(33.33%)의 __getattr__ 첫 접근 None 반환 변이와 0%-커버리지 __dir__,
#   그리고 quality_gates/fault_harness.py(<=56%)의 미테스트 카오스 모드·Short-Read 경계·inject_fs_fault 통과 반환·
#   _BrokenPipeStream.isatty() 변이가 생존했다. 고속 인프로세스 단위 테스트로 두 모듈 모두 >= 85% Mutation Score를 달성한다.
#   참고 도서: 유닛 테스팅 단위 테스트(Vladimir Khorikov), 레거시코드활용전략(Michael Feathers).
#   참고 논문·표준: PEP 562 (https://peps.python.org/pep-0562/), Papadakis et al. 2019 (DOI 10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4:2021, ISTQB CTFL v4.0.1 §4.3.
# [동작] 입력: quality_gates 패키지 네임스페이스, 모의 소켓/파일시스템 대상, 임시 디렉터리 →
#   처리: PEP 562 __getattr__/__dir__, _BrokenPipeStream, inject_fs_fault, inject_subprocess_chaos 전 7모드,
#   send_socket_short_read 경계, inject_adversarial_paths 전 분기 단언 →
#   출력: 전 케이스 통과 시 exit 0
# [확인] `python3 -B -m unittest tests/test_quality_gates_harness_unit.py -v`, `tests/test_quality_gates_mutation.py`,
#   `arch-fitness.py --strict`, `ruff check`, `source-header lint --strict` 통과.
# [한계] POSIX 파일 권한(chmod 0o000)과 심볼릭 링크를 전제로 테스트한다.

from __future__ import annotations

import errno
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import quality_gates
from quality_gates import fault_harness


class QualityGatesPackageAndFaultHarnessUnitTests(unittest.TestCase):
    """High-kill-rate unit tests for quality_gates/__init__.py and quality_gates/fault_harness.py."""

    def test_package_lazy_getattr_first_access_unknown_and_dir(self) -> None:
        symbol_name = "parse_target_python_version"
        had_cached = symbol_name in quality_gates.__dict__
        cached_value = quality_gates.__dict__.pop(symbol_name, None)
        try:
            first_access = getattr(quality_gates, symbol_name)
            self.assertIsNotNone(first_access)
            self.assertTrue(callable(first_access))
            self.assertEqual(first_access("3.9"), (3, 9))
        finally:
            if had_cached and cached_value is not None:
                quality_gates.__dict__[symbol_name] = cached_value

        missing_symbol = "nonexistent_quality_gates_symbol_xyz"
        with self.assertRaises(AttributeError):
            getattr(quality_gates, missing_symbol)

        self.assertEqual(quality_gates.__dir__(), list(quality_gates.__all__))
        self.assertEqual(dir(quality_gates), sorted(quality_gates.__all__))

    def test_broken_pipe_stream_and_inject_fs_fault_boundaries(self) -> None:
        original_stdout = sys.stdout
        with fault_harness.inject_broken_pipe():
            self.assertIs(sys.stdout.isatty(), False)
            with self.assertRaises(BrokenPipeError) as write_err:
                sys.stdout.write("hello")
            self.assertEqual(write_err.exception.errno, errno.EPIPE)
            with self.assertRaises(BrokenPipeError) as flush_err:
                sys.stdout.flush()
            self.assertEqual(flush_err.exception.errno, errno.EPIPE)
        self.assertIs(sys.stdout, original_stdout)

        class _CounterTarget:
            def increment(self, value: int) -> int:
                return value + 1

        target_obj = _CounterTarget()
        with fault_harness.inject_fs_fault(target_obj, "increment") as default_tracker:
            with self.assertRaises(OSError) as default_err:
                target_obj.increment(5)
            self.assertEqual(default_err.exception.errno, errno.ENOSPC)
            self.assertEqual(target_obj.increment(5), 6)
            self.assertEqual(default_tracker["calls"], 2)

        with fault_harness.inject_fs_fault(
            target_obj,
            "increment",
            errno_code=errno.EACCES,
            fail_on_call=2,
        ) as second_tracker:
            self.assertEqual(target_obj.increment(10), 11)
            with self.assertRaises(OSError) as second_err:
                target_obj.increment(10)
            self.assertEqual(second_err.exception.errno, errno.EACCES)
            self.assertEqual(target_obj.increment(20), 21)
            self.assertEqual(second_tracker["calls"], 3)
        self.assertEqual(target_obj.increment(30), 31)

    def test_subprocess_chaos_all_modes_and_unknown_mode_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            pidfile = root / "child.pid"
            expected_markers = (
                ("hang", None, "time.sleep(30)"),
                ("sigabrt", None, "signal.SIGABRT"),
                ("orphan_child", pidfile, str(pidfile)),
                ("orphan_child", None, "subprocess.Popen(['/bin/sleep', '30'])"),
                ("corrupt_utf8", None, "\\xff\\xfe\\x80"),
                ("oom_bomb", None, "range(160)"),
                ("pty_ansi_leak", None, "sys.stdout.isatty()"),
                ("setsid_escape", None, "start_new_session=True"),
            )
            for index, (mode, pid_arg, expected_fragment) in enumerate(expected_markers):
                script = fault_harness.inject_subprocess_chaos(
                    root / "scripts",
                    f"chaos-{index}.py",
                    mode,
                    pidfile_path=pid_arg,
                )
                content = script.read_text(encoding="utf-8")
                self.assertTrue(content.startswith(f"#!{sys.executable}\n"))
                self.assertIn(expected_fragment, content)
                if mode == "orphan_child" and pid_arg is None:
                    self.assertNotIn("write(str(child.pid))", content)
                self.assertTrue(os.access(script, os.X_OK))

            with self.assertRaisesRegex(ValueError, "Unknown subprocess chaos mode"):
                fault_harness.inject_subprocess_chaos(root, "bad.py", "unknown_mode")

    def test_socket_short_read_boundaries_and_adversarial_paths(self) -> None:
        class _FakeSocket:
            def __init__(self) -> None:
                self.chunks: list[bytes] = []

            def sendall(self, data: bytes) -> None:
                self.chunks.append(data)

        with mock.patch("quality_gates.fault_harness.time.sleep") as sleep_spy:
            default_sock = _FakeSocket()
            fault_harness.send_socket_short_read(default_sock, b"01234567")
            self.assertEqual(default_sock.chunks, [b"0123", b"4567"])
            sleep_spy.assert_called_once_with(0.01)

            sleep_spy.reset_mock()
            eof_sock = _FakeSocket()
            fault_harness.send_socket_short_read(eof_sock, b"0123456789", split_at=2, delay_seconds=0.0, eof_after=6)
            self.assertEqual(eof_sock.chunks, [b"01", b"2345"])
            sleep_spy.assert_not_called()

            for split_value, payload, expected in (
                (0, b"abcd", [b"abcd"]),
                (-1, b"abcd", [b"abcd"]),
                (1, b"abcd", [b"a", b"bcd"]),
                (3, b"abcd", [b"abc", b"d"]),
                (4, b"abcd", [b"abcd"]),
                (5, b"abcd", [b"abcd"]),
                (0, b"", []),
            ):
                bound_sock = _FakeSocket()
                fault_harness.send_socket_short_read(bound_sock, payload, split_at=split_value, delay_seconds=0.0)
                self.assertEqual(bound_sock.chunks, expected, msg=f"split={split_value}, payload={payload!r}")

            empty_eof_sock = _FakeSocket()
            fault_harness.send_socket_short_read(empty_eof_sock, b"abcd", split_at=2, delay_seconds=0.0, eof_after=0)
            self.assertEqual(empty_eof_sock.chunks, [])

        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir) / "adv"
            with fault_harness.inject_adversarial_paths(base) as fixture:
                self.assertTrue(fixture.broken_symlink.is_symlink())
                self.assertFalse(fixture.broken_symlink.exists())
                self.assertTrue(fixture.cyclic_symlink_a.is_symlink())
                self.assertTrue(fixture.cyclic_symlink_b.is_symlink())
                self.assertTrue(fixture.nfc_korean_file.is_file())
                self.assertTrue(fixture.nfd_korean_file.is_file())
                self.assertTrue(fixture.special_chars_file.is_file())
                self.assertTrue(fixture.dash_prefixed_file.is_file())
                locked_mode = stat.S_IMODE(os.stat(fixture.locked_directory).st_mode)
                self.assertEqual(locked_mode, 0)
            restored_mode = stat.S_IMODE(os.stat(fixture.locked_directory).st_mode)
            self.assertEqual(restored_mode, stat.S_IRWXU)


if __name__ == "__main__":
    unittest.main()
