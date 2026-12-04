"""Acceptance scenarios for JobControlTerminal on a real controlling PTY."""
import os
import sys
import tempfile
import time
import signal
import termios
import unittest
from pathlib import Path

from terminal_session import ConsoleError, JobControlTerminal

WORKER = [sys.executable, '-B', str(Path(__file__).with_name('console_worker.py'))]


def wait_until(description, predicate, timeout=10.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f'timed out waiting for: {description}')
        time.sleep(interval)


def pid_alive(pid):
    if not pid:
        return False
    try:
        with open(f'/proc/{pid}/status') as handle:
            return 'State:\tZ' not in handle.read()
    except FileNotFoundError:
        return False


def read_pid(path):
    try:
        return int(Path(path).read_text().strip())
    except (FileNotFoundError, ValueError):
        return 0


class ConsoleCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.trace = []

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def note(self, message):
        stamped = f'{time.strftime("%H:%M:%S")} {message}'
        self.trace.append(stamped)
        print(f'[console] {stamped}')

    def worker(self, mode, *args):
        return WORKER + [mode, *[str(a) for a in args]]

    def wait_output(self, term, needle, timeout=3.0):
        """Read until `needle` has appeared in the captured stream."""
        data = b''
        deadline = time.monotonic() + timeout
        while needle not in data and time.monotonic() < deadline:
            try:
                data += term.read(timeout=0.1)
            except TimeoutError:
                continue
        self.assertTrue(needle in data, f'never saw {needle!r} in {data!r}')
        return data


class AcceptanceTests(ConsoleCase):
    def test_full_rotation_with_failures_and_control_keys(self):
        with JobControlTerminal(rows=24, columns=80) as term:
            # 1. A starts, disables echo/canonical, rebinds VINTR to Ctrl-],
            #    and keeps ISIG with VSUSP still Ctrl-Z.
            started_a = term.start('A', self.worker('setup'))
            self.assertEqual(started_a['pgid'], started_a['pid'])
            view = self.wait_output(term, b'fg=')
            self.assertIn(f'fg={started_a["pid"]}'.encode(), view)
            self.assertIn(b'echo=0 canon=0 isig=1 vintr=1d vsusp=1a', view)
            self.note(f'A start pid={started_a["pid"]} '
                      f'fg={started_a["pid"]} echo=0 canon=0 vintr=1d')

            # Real Ctrl-Z stops A; the console returns to the idle group in
            # the initial mode, and A's changed mode is not left behind.
            term.write(b'\x1a')
            stopped = term.wait('A', timeout=2)
            self.assertEqual(stopped, {'state': 'stopped',
                                       'signal': signal.SIGTSTP,
                                       'exit_code': None})
            idle_pgrp = os.tcgetpgrp(term._master)
            idle_attrs = termios.tcgetattr(term._master)
            self.assertNotEqual(idle_pgrp, started_a['pgid'])
            self.assertEqual(idle_attrs[6][termios.VINTR], b'\x03')
            self.assertTrue(idle_attrs[3] & termios.ECHO)
            self.assertTrue(idle_attrs[3] & termios.ICANON)
            self.note(f'A stopped signal={stopped["signal"]} '
                      f'idle_fg={idle_pgrp} vintr=03')

            # Idle bytes are refused now and never queue for the next job.
            with self.assertRaises(ConsoleError) as caught:
                term.write(b'queued?')
            self.assertEqual(caught.exception.reason, 'no_foreground')

            # 2. An executable whose interpreter does not exist.
            broken = self.path('broken-tool')
            Path(broken).write_text('#!/nonexistent/interpreter-xyz\nprint(1)\n')
            os.chmod(broken, 0o755)
            with self.assertRaises(ConsoleError) as caught:
                term.start('broken', [broken])
            self.assertEqual(caught.exception.reason, 'exec_failed')
            self.assertEqual(caught.exception.errno, 2)  # ENOENT
            self.note(f'broken interpreter -> {caught.exception.reason} '
                      f'errno={caught.exception.errno}')

            # 3. A program that really ran, recorded its PID, then exited
            #    before writing b'R'.
            silent_pid = self.path('silent.pid')
            silent = (f'import os; open({silent_pid!r},"w").write(str(os.getpid())); '
                      f'raise SystemExit(5)')
            with self.assertRaises(ConsoleError) as caught:
                term.start('B', [sys.executable, '-B', '-c', silent])
            self.assertEqual(caught.exception.reason, 'ready_failed')
            candidate = read_pid(silent_pid)
            self.assertTrue(candidate)
            self.assertFalse(pid_alive(candidate))
            self.note(f'ran-then-exited candidate pid={candidate} '
                      f'{caught.exception.reason} reclaimed=True')

            # A stayed in its original process, still stopped; the idle
            # console is still intact after all rejected candidates.
            self.assertEqual(term.wait('A', timeout=0)['state'], 'stopped')
            self.assertTrue(pid_alive(started_a['pid']))
            self.note(f'after failures A pid={started_a["pid"]} still stopped, '
                      f'idle_fg={os.tcgetpgrp(term._master)}')

            # 4. B reuses the failed ID, sees its own real foreground group and
            #    the initial terminal mode, and reads exactly this one line.
            started_b = term.start('B', self.worker('echo'))
            view_b = self.wait_output(term, f'fg={started_b["pid"]}'.encode())
            self.assertIn(f'fg={started_b["pid"]}'.encode(), view_b)
            self.assertIn(b'echo=1 canon=1 isig=1 vintr=03', view_b)
            term.write(b'line-for-B\n')
            self.wait_output(term, b"B line='line-for-B\\n'")
            self.note(f'B start pid={started_b["pid"]} fg={started_b["pid"]} '
                      f'initial mode; read only line-for-B')

            # Ctrl-C at the real terminal ends B with -SIGINT; A is untouched.
            term.write(b'\x03')
            exited_b = term.wait('B', timeout=2)
            self.assertEqual(exited_b, {'state': 'exited', 'signal': None,
                                        'exit_code': -signal.SIGINT})
            self.assertEqual(term.wait('A', timeout=0)['state'], 'stopped')
            self.note(f'B Ctrl-C -> exit_code={exited_b["exit_code"]}; '
                      f'A still stopped')

            # 5. Resume A: same PID, its group back in front, saved mode
            #    (VINTR=Ctrl-]) active. Ctrl-C is then plain data and only
            #    Ctrl-] stops A with -SIGINT.
            term.resume('A')
            self.assertEqual(os.tcgetpgrp(term._master), started_a['pgid'])
            self.assertEqual(
                termios.tcgetattr(term._master)[6][termios.VINTR], b'\x1d')
            term.write(b'\x03')
            self.wait_output(term, b'A read=03')
            term.write(b'\x1d')
            exited_a = term.wait('A', timeout=2)
            self.assertEqual(exited_a, {'state': 'exited', 'signal': None,
                                        'exit_code': -signal.SIGINT})
            self.note(f'A resume pid={started_a["pid"]} fg={started_a["pid"]} '
                      f'vintr=1d: Ctrl-C read as 03, Ctrl-] exit={exited_a["exit_code"]}')

    def test_ready_timeout_reclaims_candidate_and_close_reaps_stopped(self):
        candidate_pid = self.path('candidate.pid')
        slow = (f'import os,time; open({candidate_pid!r},"w").write(str(os.getpid())); '
                f'time.sleep(30)')
        with JobControlTerminal() as term:
            leader_group = os.tcgetpgrp(term._master)
            with self.assertRaises(ConsoleError) as caught:
                term.start('slow', [sys.executable, '-B', '-c', slow], timeout=0.5)
            self.assertEqual(caught.exception.reason, 'ready_timeout')
            pid = read_pid(candidate_pid)
            wait_until('slow candidate reclaimed', lambda: not pid_alive(pid))
            self.assertFalse(pid_alive(pid))
            self.assertEqual(os.tcgetpgrp(term._master), leader_group)
            self.note(f'ready_timeout pid={pid} reclaimed; idle_fg={leader_group}')

        term = JobControlTerminal()
        stopped_pid_path = self.path('stopped.pid')
        hold_code = ('import os,sys,time\n'
                     f'open({stopped_pid_path!r},"w").write(str(os.getpid()))\n'
                     'fd=int(os.environ["DIAGNOSTIC_READY_FD"])\n'
                     'os.write(fd,b"R")\nos.read(fd,1)\nos.close(fd)\n'
                     'os.open("/dev/tty", os.O_RDWR)\n'
                     'print("stopped-ready", flush=True)\n'
                     'time.sleep(30)\n')
        started = term.start('stopper', [sys.executable, '-B', '-c', hold_code])
        self.wait_output(term, b'stopped-ready')
        term.write(b'\x1a')
        self.assertEqual(term.wait('stopper', timeout=2)['state'], 'stopped')
        pid = started['pid']
        self.assertTrue(pid_alive(pid))
        term.close()
        term.close()  # idempotent
        wait_until('stopped job reaped on close', lambda: not pid_alive(pid))
        self.assertFalse(pid_alive(pid))
        for attempt in ('read', 'write', 'start'):
            with self.assertRaises(ConsoleError) as caught:
                if attempt == 'read':
                    term.read(timeout=1)
                elif attempt == 'write':
                    term.write(b'x')
                else:
                    term.start('after', ['/bin/true'])
            self.assertEqual(caught.exception.reason, 'closed')
        self.note(f'close reaped stopped pid={pid}; later calls report closed')


class ValidationTests(ConsoleCase):
    def test_constructor_and_argument_validation(self):
        for bad in (0, 65536, False, 2.0):
            with self.assertRaises(ValueError):
                JobControlTerminal(rows=bad, columns=80)
        with self.assertRaises(ValueError):
            JobControlTerminal(rows=24, columns=-1)

        with JobControlTerminal() as term:
            job = self.worker('exit', 0)
            for bad in ([''], ['a'] * 33, ['x' * 4097], ['bad\x00arg'], ['']):
                with self.assertRaises(ValueError):
                    term.start('id', bad)
            with self.assertRaises(ValueError):
                term.start('', job)
            with self.assertRaises(ValueError):
                term.start('x' * 65, job)
            for bad_timeout in (-1, 31, float('inf'), float('nan'), True, None):
                with self.assertRaises(ValueError):
                    term.start('id', job, timeout=bad_timeout)
            self.assertEqual(len(term._done_ids), 0)  # rejected starts added nothing

    def test_successful_id_reuse_fails_but_failed_id_retries(self):
        with JobControlTerminal() as term:
            with self.assertRaises(ConsoleError):
                term.start('X', [sys.executable, '-B', '-c', 'raise SystemExit(1)'])
            # The same ID may be retried after a failed start.
            started = term.start('X', self.worker('exit', 0))
            self.assertEqual(term.wait('X', timeout=2)['exit_code'], 0)
            with self.assertRaises(ValueError):
                term.start('X', self.worker('exit', 0))
            # A ninth successful start is refused (X + j0..j6 = eight so far).
            for index in range(7):
                term.start(f'j{index}', self.worker('exit', 0))
                term.wait(f'j{index}', timeout=2)
            with self.assertRaises(ValueError):
                term.start('ninth', self.worker('exit', 0))

    def test_busy_start_does_not_run_command(self):
        marker = self.path('busy.marker')
        command = [sys.executable, '-B', '-c',
                   f'open({marker!r}, "w").write("ran")']
        hold = ('import os,sys,time\n'
                'fd=int(os.environ["DIAGNOSTIC_READY_FD"])\n'
                'os.write(fd,b"R")\nos.read(fd,1)\nos.close(fd)\n'
                'os.open("/dev/tty",os.O_RDWR)\n'
                'print("held",flush=True)\ntime.sleep(30)\n')
        with JobControlTerminal() as term:
            term.start('first', [sys.executable, '-B', '-c', hold])
            self.wait_output(term, b'held')
            with self.assertRaises(ConsoleError) as caught:
                term.start('second', command)
            self.assertEqual(caught.exception.reason, 'busy')
            time.sleep(0.1)
            self.assertFalse(os.path.exists(marker))  # the command never ran
            self.note('busy start refused; the command file was never created')
            term.write(b'\x03')
            self.assertEqual(term.wait('first', timeout=2)['exit_code'],
                             -signal.SIGINT)

    def test_input_queued_before_a_stop_never_reaches_the_next_job(self):
        with JobControlTerminal() as term:
            term.start('A', self.worker('setup'))
            self.wait_output(term, b'fg=')
            term.resume if False else None
            term.write(b'\x1a')
            self.assertEqual(term.wait('A', timeout=2)['state'], 'stopped')
            term.resume('A')
            # Race a byte against a stop: whether or not A reads it, it must
            # never be delivered to the following job.
            term.write(b'Q')
            term.write(b'\x1a')
            self.assertEqual(term.wait('A', timeout=2)['state'], 'stopped')
            term.start('B', self.worker('echo'))
            view = self.wait_output(term, f'fg={self.path}'.encode() if False else b'f'.replace(b'f', b'fg='))
            self.assertNotIn(b'Q', view.replace(b'\r', b'').split(b'fg=')[0])
            term.write(b'ok\n')
            line = self.wait_output(term, b"B line='ok\\n'")
            self.assertIn(b"B line='ok\\n'", line)
            self.assertNotIn(b"line='Q", line)
            term.write(b'\x03')
            self.assertEqual(term.wait('B', timeout=2)['exit_code'], -signal.SIGINT)
            self.note('queued byte before stop was flushed; B read only ok')


if __name__ == '__main__':
    unittest.main()