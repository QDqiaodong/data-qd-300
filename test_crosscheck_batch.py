"""Acceptance scenarios for DiagnosticBatch.submit_crosscheck."""
import json
import os
import random
import shutil
import sys
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path

from terminal_session import CrosscheckJob, DiagnosticBatch, _ReportCapture

WORKER = [sys.executable, '-B', str(Path(__file__).with_name('crosscheck_worker.py'))]
MISSING = ['/nonexistent/crosscheck-binary-xyz']
MAX_CHANNELS = 524288


def wait_until(description, predicate, timeout=15.0, interval=0.02):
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


def dir_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


class CrosscheckCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scratch = tempfile.mkdtemp(prefix='scratch-', dir=self.tmp.name)
        self.trace = []

    def tearDown(self):
        # Every crosscheck must leave its scratch data behind cleaned.
        leftovers = dir_size(self.scratch)
        self.assertEqual(leftovers, 0, f'scratch not cleaned: {leftovers} bytes')

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def note(self, message):
        stamped = f'{time.strftime("%H:%M:%S")} {message}'
        self.trace.append(stamped)
        print(f'[crosscheck] {stamped}')

    def worker(self, mode, *args):
        return WORKER + [mode, *[str(a) for a in args]]

    def wait_long(self, handle, budget=120.0):
        """Loop the bounded public wait(timeout<=30) for long-running jobs."""
        deadline = time.monotonic() + budget
        while True:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                return handle.wait(timeout=min(30, max(0.01, remaining)))
            except TimeoutError:
                if time.monotonic() >= deadline:
                    raise

    def write_spec(self, name, spec):
        path = self.path(name)
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(spec, handle)
        return path

    def records_from_states(self, states, order):
        return [[address, states[address]] for address in order]

    def check_no_worker_leftovers(self):
        own = os.getpid()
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
                    with open(f'/proc/{pid}/cmdline', 'rb') as cmd_handle:
                        raw = cmd_handle.read()
                    with open(f'/proc/{pid}/status') as status_handle:
                        status = status_handle.read()
                except OSError:
                    continue
                argv = raw.split(b'\x00')
                is_worker = any(part.endswith(worker_name.encode()) for part in argv)
                if is_worker and '\nState:\tZ' not in status:
                    found.append(pid)
            return found

        leaked = survivors()
        if leaked:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                time.sleep(0.1)
                leaked = survivors()
                if not leaked:
                    break
        self.assertEqual(leaked, [], f'crosscheck workers leaked: {leaked}')

    # -- spec builders --------------------------------------------------

    def small_spec(self, name, states, order, **extra):
        spec = {
            'channels': len(states),
            'records': self.records_from_states(states, order),
            'chunk_size': 3,
        }
        spec.update(extra)
        return self.write_spec(name, spec)


class ScenarioOneTests(CrosscheckCase):
    """Occupancy, ordering, the single minimal-address verify and clean state."""

    def _device_states(self):
        # Four channels; primary and witness disagree at 1 and 3, while the
        # total number of 1-states stays equal (two each).
        return [0, 1, 0, 1], [0, 0, 1, 1]

    def test_occupancy_single_verify_minimal_channel_and_followup_job(self):
        primary_states, witness_states = self._device_states()
        device = self.path('device.json')
        with open(device, 'w', encoding='utf-8') as handle:
            json.dump(primary_states, handle)
        verify_log = self.path('verify.log')
        witness_gate = self.path('witness.go')
        witness_hold = self.path('witness.hold')
        witness_pidfile = self.path('witness.pid')
        # Different address order on the two reports.
        primary_spec = self.small_spec(
            'primary.json', primary_states, [0, 1, 2, 3],
            pty_output='primary-pty\n')
        witness_spec = self.small_spec(
            'witness.json', witness_states, [3, 2, 1, 0],
            gate_before_write=witness_gate,
            gate_after_close=witness_hold,
            pid_file=witness_pidfile,
            pty_output='witness-pty\n')

        with DiagnosticBatch(max_active=2, output_limit=4096) as batch:
            cross = batch.submit_crosscheck(
                'x', 'pump', 4,
                self.worker('sample', primary_spec),
                self.worker('sample', witness_spec),
                self.worker('verify', device, verify_log),
                scratch_dir=self.scratch)

            # Same-target ordinary job submitted while the crosscheck owns the
            # device; a different target should still get the free PTY slot.
            follow = batch.submit(
                'follow', 'pump',
                self.worker('mutate', device, 3, 0))
            other = batch.submit(
                'other', 'fan',
                [sys.executable, '-B', '-c', 'print("fan-runs")'])
            self.assertEqual(follow.state(), 'queued')
            other_result = other.wait(timeout=10)
            self.note('other-target job used the free PTY while witness parked')
            self.assertEqual(other_result['output'].replace(b'\r\n', b'\n'),
                             b'fan-runs\n')
            self.assertEqual(follow.state(), 'queued')

            # Release the witness so it writes and closes its report, then
            # parks again without exiting. The parked process is blocked in
            # nanosleep and no longer holds any extra report descriptor.
            Path(witness_gate).touch()
            witness_pid = wait_until('witness pid file',
                                     lambda: read_pid(witness_pidfile), timeout=10)

            def witness_parked():
                if not pid_alive(witness_pid):
                    return False
                try:
                    wchan = Path(f'/proc/{witness_pid}/wchan').read_text()
                except OSError:
                    return False
                return 'nanosleep' in wchan

            wait_until('witness parks after closing its report',
                       witness_parked, timeout=10)
            self.note('witness closed its report fd but stays alive')
            self.assertEqual(cross.state(), 'running')
            self.assertEqual(follow.state(), 'queued')
            self.assertFalse(os.path.exists(verify_log),
                             'verify must not start while the witness still runs')

            Path(witness_hold).touch()
            result = cross.wait(timeout=15)
            self.note(f'verdict={result["verdict"]} reason={result["reason"]} '
                      f'channel={result["channel"]}')

            # Exactly one verify invocation, on the smallest differing address,
            # seeing the device state before the ordinary job mutates it.
            lines = Path(verify_log).read_text().strip().splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn('channel=1', lines[0])
            self.assertIn('state=1', lines[0])
            self.note(f'verify observed: {lines[0]}')

            self.assertEqual(result['verdict'], 'mismatch')
            self.assertEqual(result['reason'], None)
            self.assertEqual(result['channel'], 1)
            self.assertEqual(result['verify']['outcome'], 'exited')
            self.assertEqual(result['verify']['exit_code'], 0)
            for stage in ('primary', 'witness', 'verify'):
                self.assertIsNotNone(result[stage])
                self.assertEqual(result[stage]['outcome'], 'exited')
            self.assertTrue(result['primary']['output'].endswith(b'primary-pty\n'))
            self.assertTrue(result['witness']['output'].endswith(b'witness-pty\n'))

            # Now the same-target ordinary job gets the device and changes it.
            follow_result = follow.wait(timeout=10)
            self.note(f'follow-up job ran after crosscheck: '
                      f'{follow_result["outcome"]}')
            self.assertEqual(follow_result['outcome'], 'exited')
            with open(device, encoding='utf-8') as handle:
                self.assertEqual(json.load(handle), [0, 1, 0, 0])

            # Repeated waits hand back independent, immutable copies.
            again = cross.wait(timeout=0)
            self.assertEqual(again, result)
            again['channel'] = 999
            again['primary']['exit_code'] = 42
            self.assertEqual(cross.wait(timeout=0), result)

    def test_match_runs_no_verify_with_different_report_order(self):
        states = [1, 0, 1, 0]
        device = self.path('device2.json')
        with open(device, 'w', encoding='utf-8') as handle:
            json.dump(states, handle)
        verify_log = self.path('verify2.log')
        primary_spec = self.small_spec('p2.json', states, [0, 1, 2, 3])
        witness_spec = self.small_spec('w2.json', states, [3, 1, 0, 2])
        with DiagnosticBatch(max_active=1, output_limit=2048) as batch:
            cross = batch.submit_crosscheck(
                'm', 'pump', 4,
                self.worker('sample', primary_spec),
                self.worker('sample', witness_spec),
                self.worker('verify', device, verify_log),
                scratch_dir=self.scratch)
            result = cross.wait(timeout=15)
        self.assertEqual(result['verdict'], 'match')
        self.assertIsNone(result['reason'])
        self.assertIsNone(result['channel'])
        self.assertIsNone(result['verify'])
        self.assertFalse(os.path.exists(verify_log))
        self.check_no_worker_leftovers()


class ScenarioTwoTests(CrosscheckCase):
    """Maximum-size reports, invalid reports, failed stages and real tails."""

    def test_max_size_mismatch_memory_and_scratch_peaks_with_one_slot(self):
        channels = MAX_CHANNELS
        rng = random.Random(20261204)
        order = list(range(channels))
        rng.shuffle(order)
        primary_states = [rng.randrange(2) for _ in range(channels)]
        witness_states = list(primary_states)
        # Make a few precise differences; the first differing address is known.
        first = channels // 3
        witness_states[first] ^= 1
        witness_states[first + 100] ^= 1
        witness_order = list(order)
        rng.shuffle(witness_order)
        primary_spec = self.write_spec('big-p.json', {
            'channels': channels,
            'records': self.records_from_states(primary_states, order),
            'chunk_size': 65537,
            'pty_output': 'P' * 128,
        })
        witness_spec = self.write_spec('big-w.json', {
            'channels': channels,
            'records': self.records_from_states(witness_states, witness_order),
            'chunk_size': 4099,
            'pty_output': 'W' * 128,
        })
        device = self.path('big-device.json')
        with open(device, 'w', encoding='utf-8') as handle:
            json.dump(primary_states, handle)
        verify_log = self.path('big-verify.log')

        peak_holder = {'value': 0}
        stop = {'flag': False}

        def measure_scratch():
            while not stop['flag']:
                peak_holder['value'] = max(peak_holder['value'],
                                           dir_size(self.scratch))
                time.sleep(0.01)

        measurer = __import__('threading').Thread(target=measure_scratch, daemon=True)
        measurer.start()
        # Spec methodology: in an otherwise-idle CPython process, begin
        # tracemalloc after the batch exists but before the crosscheck is
        # submitted, and measure the net heap peak from submission to wait.
        batch = DiagnosticBatch(max_active=1, output_limit=2048)
        tracemalloc.start()
        try:
            cross = batch.submit_crosscheck(
                'big', 'rack', channels,
                self.worker('sample', primary_spec),
                self.worker('sample', witness_spec),
                self.worker('verify', device, verify_log),
                scratch_dir=self.scratch)
            result = self.wait_long(cross)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
            stop['flag'] = True
            measurer.join(timeout=2)
        batch.close()

        self.assertEqual(result['verdict'], 'mismatch')
        self.assertEqual(result['channel'], first)
        self.assertEqual(result['reason'], None)
        # PTY output really happened and was retained by the ring.
        self.assertTrue(result['primary']['output'].endswith(b'P'))
        self.assertTrue(result['witness']['output'].endswith(b'W'))
        self.note(f'max channels={channels}, first mismatch={first}, '
                  f'heap peak net add={peak / 1048576:.3f} MiB, '
                  f'scratch peak={peak_holder["value"]} bytes')
        self.assertLess(peak, 4 * 1024 * 1024,
                        f'Python heap peak {peak} exceeds the 4 MiB budget')
        # Two full raw reports (each exactly channels*5 bytes) fit under 6 MiB.
        self.assertLessEqual(peak_holder['value'], 6 * 1024 * 1024)
        self.check_no_worker_leftovers()

    def test_duplicate_address_at_readback_end_makes_indeterminate(self):
        channels = 16
        primary_states = [0] * channels
        witness_states = [1] * channels
        witness_states[5] = 0
        order = list(range(channels))
        primary_spec = self.small_spec('dup-p.json', primary_states, order)
        # Same record count: replace the final legal record with an address
        # already reported earlier, keeping the earlier differences intact.
        witness_records = self.records_from_states(witness_states, order)
        witness_records[-1] = [0, witness_states[0]]
        witness_spec = self.write_spec('dup-w.json', {
            'channels': channels,
            'records': witness_records,
            'chunk_size': 3,
        })
        verify_log = self.path('dup-verify.log')
        device = self.path('dup-device.json')
        with open(device, 'w', encoding='utf-8') as handle:
            json.dump(primary_states, handle)
        with DiagnosticBatch(max_active=2, output_limit=2048) as batch:
            cross = batch.submit_crosscheck(
                'dup', 'pump', channels,
                self.worker('sample', primary_spec),
                self.worker('sample', witness_spec),
                self.worker('verify', device, verify_log),
                scratch_dir=self.scratch)
            follow = batch.submit(
                'dup-follow', 'pump',
                self.worker('mutate', device, 0, 1))
            result = cross.wait(timeout=20)
            follow_result = follow.wait(timeout=10)

        self.assertEqual(result['verdict'], 'indeterminate')
        self.assertEqual(result['reason'], 'witness_invalid')
        self.assertIsNone(result['channel'])
        self.assertIsNone(result['verify'])
        self.assertFalse(os.path.exists(verify_log))
        # Real process/PTY results remain even though the report was invalid.
        self.assertEqual(result['witness']['outcome'], 'exited')
        self.assertEqual(result['witness']['exit_code'], 0)
        self.assertEqual(follow_result['outcome'], 'exited')
        self.note('duplicate readback address -> witness_invalid; '
                  'same-target ordinary job ran afterwards')
        self.check_no_worker_leftovers()

    def test_nonzero_exit_and_corrupt_report_are_reported_separately(self):
        channels = 8
        states = [0, 1, 0, 1, 1, 0, 1, 0]
        order = list(range(channels))
        good_spec = self.small_spec('gz.json', states, order)

        # Stage exits non-zero with PTY output: primary_failed, real code kept.
        fail_spec = self.small_spec(
            'fail.json', states, order,
            pty_output='FAIL-TAIL\n', exit_code=23)
        with DiagnosticBatch(max_active=1, output_limit=2048) as batch:
            cross = batch.submit_crosscheck(
                'fail-x', 'pump', channels,
                self.worker('sample', fail_spec),
                self.worker('sample', good_spec),
                MISSING,
                scratch_dir=self.scratch)
            result = cross.wait(timeout=20)
        self.assertEqual(result['verdict'], 'indeterminate')
        self.assertEqual(result['reason'], 'primary_failed')
        self.assertEqual(result['primary']['exit_code'], 23)
        self.assertTrue(result['primary']['output'].endswith(b'FAIL-TAIL\n'))
        self.assertIsNone(result['witness'])
        self.assertIsNone(result['verify'])
        self.note(f'non-zero exit -> {result["reason"]} code=23, tail retained')

        # Stage exits zero with a corrupt report: witness_invalid.
        corrupt_spec = self.small_spec(
            'corrupt.json', states, order, error='bad_status',
            pty_output='CORRUPT-TAIL\n')
        with DiagnosticBatch(max_active=1, output_limit=2048) as batch:
            cross = batch.submit_crosscheck(
                'bad-x', 'pump', channels,
                self.worker('sample', good_spec),
                self.worker('sample', corrupt_spec),
                MISSING,
                scratch_dir=self.scratch)
            result = cross.wait(timeout=20)
        self.assertEqual(result['verdict'], 'indeterminate')
        self.assertEqual(result['reason'], 'witness_invalid')
        self.assertEqual(result['witness']['exit_code'], 0)
        self.assertTrue(result['witness']['output'].endswith(b'CORRUPT-TAIL\n'))
        self.note('zero exit with bad status byte -> witness_invalid')
        self.check_no_worker_leftovers()

    def test_start_failures_map_to_failed_reasons(self):
        channels = 4
        states = [0, 1, 1, 0]
        good_spec = self.small_spec('sg.json', states, [0, 1, 2, 3])
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            cross = batch.submit_crosscheck(
                'sf1', 'pump', channels,
                MISSING,
                self.worker('sample', good_spec),
                MISSING,
                scratch_dir=self.scratch)
            result = cross.wait(timeout=20)
        self.assertEqual(result['reason'], 'primary_failed')
        self.assertEqual(result['primary']['outcome'], 'start_failed')

        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            cross = batch.submit_crosscheck(
                'sf2', 'pump', channels,
                self.worker('sample', good_spec),
                MISSING,
                MISSING,
                scratch_dir=self.scratch)
            result = cross.wait(timeout=20)
        self.assertEqual(result['reason'], 'witness_failed')
        self.assertEqual(result['witness']['outcome'], 'start_failed')
        self.assertIsNone(result['verify'])

    def test_verify_failure_keeps_proven_mismatch(self):
        primary_states = [0, 1]
        witness_states = [1, 1]
        primary_spec = self.small_spec('vp.json', primary_states, [0, 1])
        witness_spec = self.small_spec('vw.json', witness_states, [1, 0])
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            cross = batch.submit_crosscheck(
                'vf', 'pump', 2,
                self.worker('sample', primary_spec),
                self.worker('sample', witness_spec),
                MISSING,
                scratch_dir=self.scratch)
            result = cross.wait(timeout=20)
        self.assertEqual(result['verdict'], 'mismatch')
        self.assertEqual(result['channel'], 0)
        self.assertEqual(result['reason'], 'verify_failed')
        self.assertEqual(result['verify']['outcome'], 'start_failed')
        self.note('verify start failure retained alongside the proven mismatch')


class ScenarioThreeTests(CrosscheckCase):
    """Cancellation mid-report, real-PID teardown and post-close handles."""

    def test_cancel_while_witness_report_open_blocks_verify_and_followup(self):
        channels = 32
        primary_states = [0] * channels
        witness_states = [1] * channels
        witness_gate = self.path('wit-go.flag')
        witness_mid = self.path('wit-mid.flag')
        witness_pid = self.path('wit.pid')
        verify_log = self.path('cancel-verify.log')
        device = self.path('cancel-device.json')
        with open(device, 'w', encoding='utf-8') as handle:
            json.dump(primary_states, handle)
        primary_spec = self.small_spec('cp.json', primary_states,
                                       list(range(channels)))
        witness_spec = self.small_spec(
            'cw.json', witness_states, list(range(channels)),
            gate_before_write=witness_gate,
            gate_mid_write=witness_mid,
            pid_file=witness_pid,
            close_fd=False)
        with DiagnosticBatch(max_active=2, output_limit=2048) as batch:
            cross = batch.submit_crosscheck(
                'cancel-x', 'pump', channels,
                self.worker('sample', primary_spec),
                self.worker('sample', witness_spec),
                self.worker('verify', device, verify_log),
                scratch_dir=self.scratch)
            follow = batch.submit(
                'cancel-follow', 'pump',
                self.worker('mutate', device, 0, 1))
            wait_until('witness starts and parks before its report',
                       lambda: read_pid(witness_pid), timeout=10)
            Path(witness_gate).touch()
            # The witness now writes half the report and parks with the
            # channel still open; wait for it to be blocked on the gate.
            def witness_parked_mid_report():
                pid = read_pid(witness_pid)
                if not pid_alive(pid):
                    return False
                try:
                    return 'nanosleep' in Path(
                        f'/proc/{pid}/wchan').read_text()
                except OSError:
                    return False

            wait_until('witness parks mid-report with the channel open',
                       witness_parked_mid_report, timeout=10)
            pid = read_pid(witness_pid)
            self.assertTrue(pid_alive(pid))
            self.assertTrue(cross.cancel())
            wait_until('witness process actually stops',
                       lambda: not pid_alive(pid), timeout=5)
            result = cross.wait(timeout=10)
            self.note(f'cancel verdict={result["verdict"]} '
                      f'witness outcome={result["witness"]["outcome"]}')
            self.assertEqual(result['verdict'], 'cancelled')
            self.assertIsNone(result['reason'])
            self.assertIsNone(result['channel'])
            self.assertIsNone(result['verify'])
            self.assertFalse(os.path.exists(verify_log))
            # Finished stages keep their real results.
            self.assertEqual(result['primary']['outcome'], 'exited')
            self.assertEqual(result['witness']['outcome'], 'cancelled')
            # The device is handed over only after full teardown.
            follow_result = follow.wait(timeout=10)
            self.assertEqual(follow_result['outcome'], 'exited')
            self.assertFalse(cross.cancel())
        self.check_no_worker_leftovers()

    def test_closed_batch_leaves_crosscheck_handle_readable(self):
        states = [0, 1, 0, 1]
        device = self.path('close-device.json')
        with open(device, 'w', encoding='utf-8') as handle:
            json.dump(states, handle)
        verify_log = self.path('close-verify.log')
        primary_spec = self.small_spec('cl-p.json', states, [0, 1, 2, 3])
        witness_spec = self.small_spec('cl-w.json', states, [3, 2, 1, 0])
        batch = DiagnosticBatch(max_active=1, output_limit=1024)
        cross = batch.submit_crosscheck(
            'close-x', 'pump', 4,
            self.worker('sample', primary_spec),
            self.worker('sample', witness_spec),
            self.worker('verify', device, verify_log),
            scratch_dir=self.scratch)
        # Let the crosscheck reach its natural final result first; closing an
        # otherwise-finished batch must leave that result readable afterwards.
        result_before = cross.wait(timeout=15)
        self.assertEqual(result_before['verdict'], 'match')
        batch.close()
        result = cross.wait(timeout=10)
        self.assertEqual(result['verdict'], 'match')
        self.assertIsNone(result['verify'])
        with self.assertRaises(ValueError):
            batch.submit_crosscheck(
                'late', 'pump', 4,
                self.worker('sample', primary_spec),
                self.worker('sample', witness_spec),
                MISSING,
                scratch_dir=self.scratch)

    def test_queued_cancel_never_starts_a_program(self):
        marker = self.path('queued-started.flag')
        gate = self.path('queued-gate.flag')
        holder_spec = self.small_spec('hold.json', [0, 1], [0, 1],
                                      gate_before_write=gate, close_fd=False)
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            holder = batch.submit_crosscheck(
                'holder', 'pump', 2,
                self.worker('sample', holder_spec),
                self.worker('sample', holder_spec),
                MISSING,
                scratch_dir=self.scratch)
            wait_until('holder primary starts',
                       lambda: holder.state() == 'running')
            victim_spec = self.small_spec('victim.json', [1, 0], [1, 0],
                                          pid_file=marker)
            victim = batch.submit_crosscheck(
                'victim', 'pump', 2,
                self.worker('sample', victim_spec),
                self.worker('sample', victim_spec),
                MISSING,
                scratch_dir=self.scratch)
            self.assertEqual(victim.state(), 'queued')
            self.assertTrue(victim.cancel())
            result = victim.wait(timeout=5)
            self.assertEqual(result['verdict'], 'cancelled')
            self.assertFalse(os.path.exists(marker))
            self.assertTrue(holder.cancel())
            holder.wait(timeout=10)
        self.check_no_worker_leftovers()


class ValidationTests(CrosscheckCase):
    def _argv(self):
        return [sys.executable, '-B', '-c', 'pass']

    def test_submit_crosscheck_validation(self):
        batch = DiagnosticBatch(max_active=1, output_limit=1024)
        self.addCleanup(batch.close)
        argv = self._argv()
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('', 't', 4, argv, argv, argv,
                                    scratch_dir=self.scratch)
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('id', '', 4, argv, argv, argv,
                                    scratch_dir=self.scratch)
        for bad in (0, -1, MAX_CHANNELS + 1, 1.0, True, False, '4', None):
            with self.assertRaises(ValueError):
                batch.submit_crosscheck('id', 't', bad, argv, argv, argv,
                                        scratch_dir=self.scratch)
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('id', 't', 4, [], argv, argv,
                                    scratch_dir=self.scratch)
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('id', 't', 4, argv, argv, ['a'] * 33,
                                    scratch_dir=self.scratch)
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('id', 't', 4, argv, argv, argv,
                                    scratch_dir=self.path('missing-dir'))
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('id', 't', 4, argv, argv, argv,
                                    scratch_dir=1234)
        # A regular file is not a directory.
        file_path = self.path('not-a-dir')
        Path(file_path).write_text('x')
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('id', 't', 4, argv, argv, argv,
                                    scratch_dir=file_path)
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('id', 't', 4, argv, argv, argv,
                                    scratch_dir=self.scratch, rows=0)

    def test_crosscheck_shares_job_id_and_capacity_space(self):
        argv = self._argv()
        batch = DiagnosticBatch(max_active=8, output_limit=256)
        self.addCleanup(batch.close)
        first = batch.submit('shared-id', 'tgt0', argv)
        with self.assertRaises(ValueError):
            batch.submit_crosscheck('shared-id', 'tgt1', 2, argv, argv, argv,
                                    scratch_dir=self.scratch)
        first.wait(timeout=10)
        for i in range(63):
            batch.submit_crosscheck(
                f'cc{i}', f'tgt{i + 1}', 2, argv, argv, argv,
                scratch_dir=self.scratch).wait(timeout=20)
        with self.assertRaises(ValueError):
            batch.submit('overflow', 'tgtx', argv)

    def test_pathlike_scratch_dir_accepted(self):
        argv = self._argv()
        states = [1, 0]
        spec = self.small_spec('pl.json', states, [0, 1])
        with DiagnosticBatch(max_active=1, output_limit=1024) as batch:
            cross = batch.submit_crosscheck(
                'pl', 'pump', 2,
                self.worker('sample', spec),
                self.worker('sample', spec),
                MISSING,
                scratch_dir=Path(self.scratch))
            result = cross.wait(timeout=20)
        self.assertEqual(result['verdict'], 'match')


class ReportCaptureUnitTests(unittest.TestCase):
    def _capture(self, channels):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        return _ReportCapture(channels, os.path.join(tmp, 'r.bin'))

    def test_unaligned_writes_and_valid_report(self):
        capture = self._capture(3)
        blob = b''.join(
            address.to_bytes(4, 'little') + bytes((status,))
            for address, status in ((2, 1), (0, 0), (1, 1)))
        for index in range(0, len(blob), 2):
            capture.ingest(blob[index:index + 2])
        capture.mark_eof()
        valid, reason, statuses = capture.finish()
        self.assertTrue(valid, reason)
        self.assertEqual(list(statuses), [0, 1, 1])

    def test_all_invalidity_modes(self):
        capture = self._capture(2)
        capture.ingest((0).to_bytes(4, 'little'))
        capture.mark_eof()
        valid, reason, _ = capture.finish()
        self.assertFalse(valid)
        self.assertEqual(reason, 'truncated')

        capture = self._capture(2)
        good = b''.join(
            address.to_bytes(4, 'little') + b'\x00' for address in range(2))
        capture.ingest(good + b'\x09')
        capture.mark_eof()
        valid, reason, _ = capture.finish()
        self.assertEqual(reason, 'extra_data')
        self.assertFalse(valid)

        capture = self._capture(2)
        capture.ingest((2).to_bytes(4, 'little') + b'\x00')
        capture.ingest((0).to_bytes(4, 'little') + b'\x00')
        capture.mark_eof()
        self.assertEqual(capture.finish()[1], 'out_of_range')

        capture = self._capture(2)
        capture.ingest((0).to_bytes(4, 'little') + b'\x05')
        capture.ingest((1).to_bytes(4, 'little') + b'\x00')
        capture.mark_eof()
        self.assertEqual(capture.finish()[1], 'bad_status')

        capture = self._capture(2)
        capture.ingest((0).to_bytes(4, 'little') + b'\x00')
        capture.ingest((0).to_bytes(4, 'little') + b'\x01')
        capture.mark_eof()
        self.assertEqual(capture.finish()[1], 'duplicate')

        capture = self._capture(2)
        capture.ingest((0).to_bytes(4, 'little') + b'\x00')
        capture.mark_eof()
        # Only one of two addresses ever arrives: the short report with EOF
        # is a truncated (missing-address) report.
        self.assertEqual(capture.finish()[1], 'truncated')

        capture = self._capture(2)
        capture.ingest((0).to_bytes(4, 'little') + b'\x00')
        capture.note_read_error()
        capture.mark_eof()
        self.assertEqual(capture.finish()[1], 'read_failed')

        capture = self._capture(2)
        capture.ingest((0).to_bytes(4, 'little') + b'\x00')
        # No EOF before finish -> truncated even with one good record.
        self.assertEqual(capture.finish()[1], 'truncated')


if __name__ == '__main__':
    unittest.main()
