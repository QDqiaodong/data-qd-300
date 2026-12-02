import sys
import unittest

from demo import EXPECTED, WORKER, exercise, read_to_end
from terminal_session import TerminalSession


class TerminalTests(unittest.TestCase):
    def test_real_pty_query_input_resize_and_output_drain(self):
        self.assertEqual(exercise(), EXPECTED)

    def test_idle_timeout_and_child_failure_are_distinct_from_eof(self):
        with TerminalSession(WORKER) as session:
            self.assertEqual(read_to_end(session, b'\n'), EXPECTED[0])
            with self.assertRaises(TimeoutError):
                session.read(timeout=0)
        command = [sys.executable, '-B', '-c', 'print("terminal error"); raise SystemExit(7)']
        with TerminalSession(command) as failed:
            self.assertEqual(failed.wait(), 7)
            self.assertEqual(read_to_end(failed), b'terminal error\n')
            self.assertEqual(failed.read(), b'')

    def test_drain_can_observe_exit_without_waiting_first(self):
        command = [sys.executable, '-B', '-c', 'print("goodbye")']
        with TerminalSession(command) as session:
            self.assertEqual(read_to_end(session), b'goodbye\n')
            self.assertEqual(session.wait(), 0)
