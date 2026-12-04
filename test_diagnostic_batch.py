"""Acceptance scenarios for DiagnosticBatch."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

from terminal_session import DiagnosticBatch

WORKER = [sys.executable, '-B', str(Path(__file__).with_name('batch_worker.py'))]
MISSING = ['/nonexistent/diagnostic-binary-xyz']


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
    """Observe the real process table; zombies count as gone for this purpose."""
    if not pid:
        return False
    try:
        with open(f'/proc/{pid}/status') as handle:
            for line in handle:
                if line.startswith('State:'):
                    return not line.startswith('State:\tZ')
    except FileNotFoundError:
        return False
    return True


def read_pid(path):
    try:
        return int(Path(path).read_text().strip())
    except (FileNotFoundError, ValueError):
        return 0


class BatchCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.trace = []

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def note(self, message):
        stamped = f'{time.strftime("%H:%M:%S")} {message}'
        self.trace.append(stamped)
        print(f'[batch] {stamped}')

    def worker(self, mode, *args):
        return WORKER + [mode, *[str(a) for a in args]]

    def check_no_group_leftovers(self):
        # Match only actual worker processes: the interpreter's argv must end
        # with the batch_worker.py path. A substring check would false-match
        # unrelated shells whose command line merely mentions the file name.
        own = os.getpid()
        # WORKER = [interpreter, '-B', <batch_worker.py path>]; the script
        # path is index 2. Using WORKER[1] ('-B') made the suffix match every
        # ``python3 -B`` invocation (including a surrounding ``timeout``
        # parent whose argv contains a separate '-B' part), a false leftover.
        worker_name = os.path.basename(WORKER[2])

        def survivors():
            found = []
            for entry in os.listdir('/proc'):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid == own:
                    continue
                try:
                    raw = open(f'/proc/{pid}/cmdline', 'rb').read()
                    status = open(f'/proc/{pid}/status').read()
                except OSError:
                    continue
                argv = raw.split(b'\x00')
                is_worker = any(part.endswith(worker_name.encode()) for part in argv)
                if is_worker and '\nState:\tZ' not in status:
                    found.append(pid)
            return found

        # A finished job's helpers can be briefly reparented to the container
        # init while it reaps them; require persistence before flagging.
        leaked = survivors()
        if leaked:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                time.sleep(0.1)
                leaked = survivors()
                if not leaked:
                    break
        self.assertEqual(leaked, [], f'worker processes leaked: {leaked}')


class AcceptanceOneTests(BatchCase):
    """Scenario 1: two global slots, exclusive target, SIGTERM-proof helper."""

    def test_slots_target_exclusivity_and_cancel_teardown(self):
        burst = 4096
        limit = 1024
        root_code = 7
        with DiagnosticBatch(max_active=2, output_limit=limit) as batch:
            a_pidfile = self.path('a.helper.pid')
            a_root_pidfile = self.path('a.root.pid')
            a_heartbeat = self.path('a.heartbeat')
            a = batch.submit(
                'A', 'pump',
                self.worker('hold-close', burst, root_code, a_heartbeat,
                            a_pidfile, 600, a_root_pidfile))
            wait_until('A starts', lambda: a.state() == 'running')
            self.note('A started on pump')

            b = batch.submit('B', 'pump', self.worker('sleep', 0.4))
            c = batch.submit('C', 'fan', self.worker('sleep', 600))
            d = batch.submit('D', 'pump', self.worker('echo', 'D-ran'))
            self.note('submitted B(pump) C(fan) D(pump)')

            wait_until('C starts on the free global slot',
                       lambda: c.state() == 'running')
            self.note('C started on fan')
            time.sleep(0.3)
            self.assertEqual(b.state(), 'queued')
            self.assertEqual(d.state(), 'queued')

            # Independently observe the real root exit and surviving helper.
            root_pid = wait_until('A root pid file',
                                  lambda: read_pid(a_root_pidfile), timeout=5)
            helper_pid = wait_until('A helper pid file',
                                    lambda: read_pid(a_pidfile), timeout=5)
            wait_until('A root command exits',
                       lambda: not pid_alive(root_pid), timeout=10)
            self.note(f'A root pid {root_pid} exit observed via /proc; '
                      f'helper {helper_pid} alive={pid_alive(helper_pid)}')
            self.assertTrue(pid_alive(helper_pid))
            # Neither root exit nor PTY EOF releases the slot on its own.
            self.assertEqual(a.state(), 'running')
            with self.assertRaises(TimeoutError):
                a.wait(timeout=0)
            self.assertEqual(b.state(), 'queued')
            self.assertEqual(d.state(), 'queued')

            t0 = time.monotonic()
            self.assertTrue(a.cancel())
            self.note('cancel(A) accepted')
            wait_until('A helper actually dies',
                       lambda: not pid_alive(helper_pid), timeout=3)
            self.assertLess(time.monotonic() - t0, 3.0,
                            'cancel teardown must finish within 3 seconds')
            self.note(f'A helper death observed via /proc after '
                      f'{time.monotonic() - t0:.2f}s; pump slot released')
            self.assertEqual(c.state(), 'running')

            result_a = a.wait(timeout=5)
            wait_until('B starts on pump after A released it',
                       lambda: b.state() != 'queued', timeout=5)
            self.note('B started on pump')
            self.assertEqual(d.state(), 'queued')

            result_b = b.wait(timeout=10)
            self.assertEqual(result_b['outcome'], 'exited')
            wait_until('D starts after B finishes',
                       lambda: d.state() != 'queued', timeout=5)
            self.note('D started on pump')
            result_d = d.wait(timeout=10)
            self.assertEqual(result_d['output'], b'D-ran\n')

            self.assertEqual(c.state(), 'running')
            self.assertTrue(c.cancel())
            result_c = c.wait(timeout=5)
            self.assertEqual(result_c['outcome'], 'cancelled')
            # The root really ran and was killed by SIGTERM, so its real
            # signal termination value is retained (only queued/start-failed
            # jobs report None).
            self.assertEqual(result_c['exit_code'], -15)

        expected_total = burst + len(f'root-done pid={root_pid} helper={helper_pid}\n')
        self.assertEqual(result_a['outcome'], 'cancelled')
        self.assertEqual(result_a['exit_code'], root_code,
                         'natural root exit value is retained through cancel')
        self.assertEqual(len(result_a['output']), limit)
        self.assertEqual(result_a['dropped_bytes'], expected_total - limit)
        self.assertTrue(result_a['output'].endswith(b'\n'))
        # Repeated waits return equivalent independent copies.
        again = a.wait(timeout=0)
        self.assertEqual(again, result_a)
        again['output'] = b'tampered'
        self.assertEqual(a.wait(timeout=0), result_a)
        self.assertFalse(a.cancel())
        self.check_no_group_leftovers()
        self.note('scenario 1 complete; no worker processes leaked')
        print('\n'.join(f'    {line}' for line in self.trace))


class TailWriteTests(BatchCase):
    def test_helper_writes_tail_after_root_exit_then_exits_naturally(self):
        heartbeat = self.path('e.heartbeat')
        pidfile = self.path('e.helper.pid')
        root_pidfile = self.path('e.root.pid')
        tail = 'FINAL-TAIL-MARKER\n'
        with DiagnosticBatch(max_active=1, output_limit=4096) as batch:
            e = batch.submit(
                'E', 'pump',
                self.worker('tail-write', 0, 0, heartbeat, pidfile, 30,
                            root_pidfile, 0.6, tail))
            f = batch.submit('F', 'pump', self.worker('echo', 'F-ran'))
            wait_until('E starts', lambda: e.state() == 'running')
            root_pid = wait_until('E root pid', lambda: read_pid(root_pidfile))
            helper_pid = wait_until('E helper pid', lambda: read_pid(pidfile))
            wait_until('E root exits while helper stays alive',
                       lambda: not pid_alive(root_pid) and pid_alive(helper_pid),
                       timeout=10)
            self.note('E root exited; helper still holds the PTY')
            self.assertEqual(f.state(), 'queued')

            result_e = e.wait(timeout=10)
            self.note('E helper exited naturally; pump slot released')
            wait_until('F starts only after E fully finishes',
                       lambda: f.state() != 'queued', timeout=5)
            result_f = f.wait(timeout=5)

        self.assertEqual(result_e['outcome'], 'exited')
        self.assertEqual(result_e['exit_code'], 0)
        self.assertTrue(result_e['output'].endswith(tail.encode()))
        self.assertEqual(result_f['output'], b'F-ran\n')
        self.check_no_group_leftovers()


class ShortCheckTests(BatchCase):
    def test_initial_pty_size_is_visible_to_the_command(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit('S', 'dev', self.worker('size'),
                               rows=31, columns=97)
            result = job.wait(timeout=5)
        self.assertEqual(result['outcome'], 'exited')
        self.assertEqual(result['output'], b'size=31x97\n')

    def test_queued_cancel_has_no_start_side_effect(self):
        marker = self.path('never-started')
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            holder = batch.submit('H', 'dev', self.worker('sleep', 30))
            wait_until('holder starts', lambda: holder.state() == 'running')
            victim = batch.submit('V', 'dev', self.worker('echo', 'V-ran'))
            self.assertEqual(victim.state(), 'queued')
            self.assertTrue(victim.cancel())
            self.assertFalse(victim.cancel())
            result = victim.wait(timeout=2)
            self.assertEqual(result['outcome'], 'cancelled')
            self.assertIsNone(result['exit_code'])
            self.assertEqual(result['output'], b'')
            self.assertEqual(result['dropped_bytes'], 0)
            self.assertFalse(os.path.exists(marker))
            self.assertTrue(holder.cancel())
            holder.wait(timeout=5)
        self.check_no_group_leftovers()

    def test_start_failure_releases_slot_for_same_target(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            broken = batch.submit('X', 'pump', MISSING)
            result_bad = broken.wait(timeout=5)
            self.assertEqual(result_bad['outcome'], 'start_failed')
            self.assertIsNone(result_bad['exit_code'])
            self.assertEqual(result_bad['output'], b'')
            follow = batch.submit('Y', 'pump', self.worker('echo', 'Y-ran'))
            result_ok = follow.wait(timeout=5)
            self.assertEqual(result_ok['outcome'], 'exited')
            self.assertEqual(result_ok['output'], b'Y-ran\n')

    def test_start_failure_does_not_block_other_targets(self):
        with DiagnosticBatch(max_active=2, output_limit=1024) as batch:
            broken = batch.submit('X', 'pump', MISSING)
            other = batch.submit('O', 'fan', self.worker('echo', 'fan-ok'))
            bad_result = broken.wait(timeout=5)
            good_result = other.wait(timeout=5)
            self.assertEqual(bad_result['outcome'], 'start_failed')
            self.assertEqual(good_result['output'], b'fan-ok\n')

    def test_stdout_and_stderr_share_the_single_pty(self):
        command = [sys.executable, '-B', '-c',
                   'import sys; sys.stdout.write("out\\n"); '
                   'sys.stdout.flush(); sys.stderr.write("err\\n")']
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit('M', 'dev', command)
            result = job.wait(timeout=5)
        self.assertEqual(result['outcome'], 'exited')
        # Both streams land in the one PTY capture (order within the PTY).
        self.assertEqual(result['output'].replace(b'\r\n', b'\n'), b'out\nerr\n')

    def test_close_cancels_queued_and_running_and_handles_stay_readable(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            running = batch.submit('R', 'pump', self.worker('sleep', 30))
            queued = batch.submit('Q', 'pump', self.worker('sleep', 30))
            wait_until('running job starts', lambda: running.state() == 'running')
            self.assertEqual(queued.state(), 'queued')
        batch.close()
        batch.close()  # repeatable
        self.assertEqual(running.wait(timeout=5)['outcome'], 'cancelled')
        self.assertEqual(queued.wait(timeout=5)['outcome'], 'cancelled')
        with self.assertRaises(ValueError):
            batch.submit('Z', 'pump', self.worker('echo', 'z'))
        self.check_no_group_leftovers()

    def test_signal_termination_reports_negative_signal_number(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit('K', 'dev', self.worker('signal'))
            result = job.wait(timeout=5)
        self.assertEqual(result['outcome'], 'exited')
        self.assertEqual(result['exit_code'], -15)

    def test_plain_nonzero_exit_code_is_preserved(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit('F', 'dev', self.worker('fail', 23))
            result = job.wait(timeout=5)
        self.assertEqual(result['outcome'], 'exited')
        self.assertEqual(result['exit_code'], 23)

    def test_post_root_spawn_is_killed_and_group_drains(self):
        heartbeat = self.path('g.heartbeat')
        pidfile = self.path('g.helper.pid')
        rootfile = self.path('g.root.pid')
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit(
                'G', 'pump',
                self.worker('spawn-after', 0, 0, heartbeat, pidfile, 30, rootfile))
            result = job.wait(timeout=10)
        self.assertEqual(result['outcome'], 'exited')
        self.check_no_group_leftovers()

    def test_close_tears_down_sigterm_ignoring_helper_within_three_seconds(self):
        heartbeat = self.path('h.heartbeat')
        pidfile = self.path('h.helper.pid')
        rootfile = self.path('h.root.pid')
        batch = DiagnosticBatch(max_active=1, output_limit=1024)
        job = batch.submit(
            'H', 'pump',
            self.worker('hold-close', 64, 0, heartbeat, pidfile, 600, rootfile))
        helper_pid = wait_until('helper pid', lambda: read_pid(pidfile))
        root_pid = wait_until('root pid', lambda: read_pid(rootfile))
        wait_until('root exits, helper survives',
                   lambda: not pid_alive(root_pid) and pid_alive(helper_pid))
        t0 = time.monotonic()
        batch.close()  # must drive the SIGTERM-proof helper to completion
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertFalse(pid_alive(helper_pid))
        self.assertEqual(job.state(), 'finished')
        self.assertEqual(job.wait(timeout=0)['outcome'], 'cancelled')
        self.check_no_group_leftovers()

    def test_cancel_returns_false_for_finished_and_repeat_calls(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit('N', 'dev', self.worker('echo', 'n'))
            job.wait(timeout=5)
            self.assertEqual(job.state(), 'finished')
            self.assertFalse(job.cancel())
            holder = batch.submit('HH', 'dev2', self.worker('sleep', 30))
            wait_until('holder runs', lambda: holder.state() == 'running')
            self.assertTrue(holder.cancel())
            self.assertFalse(holder.cancel())
            holder.wait(timeout=5)

    def test_max_active_eight_runs_eight_concurrently(self):
        with DiagnosticBatch(max_active=8, output_limit=256) as batch:
            jobs = [
                batch.submit(f'j{i}', f'tgt{i}', self.worker('sleep', 0.6))
                for i in range(8)
            ]
            wait_until('all eight slots occupied',
                       lambda: all(j.state() == 'running' for j in jobs))
            self.assertEqual(batch._active_count, 8)
            extra = batch.submit('extra', 'tgtx', self.worker('echo', 'x'))
            time.sleep(0.2)
            self.assertEqual(extra.state(), 'queued')
            for job in jobs:
                self.assertEqual(job.wait(timeout=10)['outcome'], 'exited')
            self.assertEqual(extra.wait(timeout=10)['output'], b'x\n')
        self.check_no_group_leftovers()


class SchedulingTests(BatchCase):
    def test_blocked_target_head_does_not_block_other_targets(self):
        with DiagnosticBatch(max_active=2, output_limit=1024) as batch:
            pump1 = batch.submit('P1', 'pump', self.worker('sleep', 0.8))
            fan1 = batch.submit('F1', 'fan', self.worker('sleep', 0.2))
            # Submission order: pump's queue head P2, then fan's F2. The busy
            # pump head must not stop F2 from taking a freed global slot.
            pump2 = batch.submit('P2', 'pump', self.worker('echo', 'p2'))
            fan2 = batch.submit('F2', 'fan', self.worker('echo', 'f2'))
            wait_until('P1 and F1 both start',
                       lambda: pump1.state() == 'running' and fan1.state() == 'running')
            self.assertEqual(pump2.state(), 'queued')
            self.assertEqual(fan2.state(), 'queued')
            wait_until('F2 takes the freed fan slot while pump stays busy',
                       lambda: fan2.state() != 'queued')
            self.assertEqual(pump2.state(), 'queued')
            self.assertEqual(fan2.wait(timeout=5)['output'], b'f2\n')
            self.assertEqual(pump2.wait(timeout=10)['output'], b'p2\n')
        self.check_no_group_leftovers()

    def test_zero_timeout_only_checks_current_result(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit('T', 'dev', self.worker('sleep', 0.5))
            wait_until('job starts', lambda: job.state() == 'running')
            with self.assertRaises(TimeoutError):
                job.wait(timeout=0)
            result = job.wait(timeout=5)
            self.assertEqual(result['outcome'], 'exited')
            self.assertEqual(job.wait(timeout=0), result)


class ValidationTests(BatchCase):
    def test_constructor_validation(self):
        for bad in (0, 9, True, 1.5, '2'):
            with self.assertRaises(ValueError):
                DiagnosticBatch(max_active=bad, output_limit=1024)
        for bad in (0, 65537, False, 2.0, None):
            with self.assertRaises(ValueError):
                DiagnosticBatch(max_active=2, output_limit=bad)

    def test_submit_validation_and_capacity(self):
        batch = DiagnosticBatch(max_active=1, output_limit=1024)
        self.addCleanup(batch.close)
        good = ['echo', 'ok']
        with self.assertRaises(ValueError):
            batch.submit('', 'target', good)
        with self.assertRaises(ValueError):
            batch.submit('x' * 65, 'target', good)
        with self.assertRaises(ValueError):
            batch.submit('id', '', good)
        with self.assertRaises(ValueError):
            batch.submit('id', 't' * 65, good)
        with self.assertRaises(ValueError):
            batch.submit('id', 't', [])
        with self.assertRaises(ValueError):
            batch.submit('id', 't', ['a'] * 33)
        with self.assertRaises(ValueError):
            batch.submit('id', 't', [''])
        with self.assertRaises(ValueError):
            batch.submit('id', 't', ['x' * 4097])
        with self.assertRaises(ValueError):
            batch.submit('id', 't', ['bad\x00arg'])
        with self.assertRaises(ValueError):
            batch.submit('id', 't', good, rows=0)
        with self.assertRaises(ValueError):
            batch.submit('id', 't', good, columns=65536)
        first = batch.submit('dup', 't', self.worker('sleep', 30))
        with self.assertRaises(ValueError):
            batch.submit('dup', 't2', good)
        self.assertEqual(len(batch._jobs), 1)  # rejected submit adds no job
        first.cancel()

    def test_batch_capacity_is_64_jobs(self):
        batch = DiagnosticBatch(max_active=8, output_limit=64)
        self.addCleanup(batch.close)
        for i in range(64):
            batch.submit(f'j{i}', f'tgt{i}', self.worker('echo', str(i)))
        with self.assertRaises(ValueError):
            batch.submit('overflow', 'tgt', ['echo', 'no'])

    def test_bad_wait_timeout(self):
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            job = batch.submit('W', 'dev', self.worker('echo', 'w'))
            for bad in (-1, 31, float('nan'), float('inf'), '2'):
                with self.assertRaises(ValueError):
                    job.wait(timeout=bad)
            job.wait(timeout=5)

    def test_retention_memory_does_not_grow_with_total_output(self):
        limit = 2048

        def big_burst_job(batch, size, tag):
            return batch.submit(
                f'big{tag}', f'dev{tag}',
                self.worker('hold-open', size, 0,
                            self.path(f'hb{tag}'), self.path(f'hp{tag}'), 5))

        with DiagnosticBatch(max_active=1, output_limit=limit) as batch:
            small = big_burst_job(batch, 4096, 's')
            small.wait(timeout=10)
            ring_after_small = len(small._ring)

            size = 8 * 1024 * 1024
            huge = big_burst_job(batch, size, 'h')
            result = huge.wait(timeout=30)

            # Structural guarantee: the retention buffer is one preallocated
            # fixed-size bytearray; producing 4000x more bytes leaves its
            # length identical, so retained memory cannot track total output.
            self.assertIsInstance(huge._ring, bytearray)
            self.assertEqual(len(huge._ring), limit)
            self.assertEqual(ring_after_small, limit)
            root_line_len = len(result['output']) - result['output'].rfind(b'root-done')
            self.assertEqual(len(result['output']), limit)
            self.assertEqual(result['dropped_bytes'], size + root_line_len - limit)
            self.note(f'{size} bytes produced; ring stays at {len(huge._ring)} bytes, '
                      f'dropped={result["dropped_bytes"]}')
        self.check_no_group_leftovers()


if __name__ == '__main__':
    unittest.main()
