import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from terminal_session import HandoffError, TerminalRelay

WORKER = [sys.executable, '-B', str(Path(__file__).with_name('relay_worker.py'))]
SLEEPER = [sys.executable, '-B', '-c', 'import time; time.sleep(30)']
OPENING = b'ready=24x80\n'
SECOND = b'ctl-ready\n'
MIB = 1 << 20


class RelayCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.control_path = os.path.join(self.tmp.name, 'control')
        self.report_path = os.path.join(self.tmp.name, 'report')
        os.mkfifo(self.control_path)
        os.mkfifo(self.report_path)
        self.control = None
        self.report = None
        self.addCleanup(self._close_channel)

    def _close_channel(self):
        for fd in (self.control, self.report):
            if fd is not None:
                os.close(fd)

    def worker_command(self):
        return WORKER + [self.control_path, self.report_path]

    def connect(self):
        self.control = os.open(self.control_path, os.O_WRONLY)
        self.report = os.open(self.report_path, os.O_RDONLY)

    def send(self, text):
        os.write(self.control, text.encode('ascii') + b'\n')

    def ask(self, text):
        self.send(text)
        reply = os.read(self.report, 4096)
        line, _, rest = reply.partition(b'\n')
        self.assertEqual(rest, b'', f'unexpected extra report bytes: {rest!r}')
        return line.decode('ascii')

    def read_line(self, handle):
        data = bytearray()
        end = 0
        while not data.endswith(b'\n'):
            kind, start, end, part = handle.read()
            self.assertEqual(kind, 'data')
            data.extend(part)
        return bytes(data), end

    def wait_bounds(self, relay, captured_end, timeout=30):
        deadline = time.monotonic() + timeout
        while relay.output_bounds()[1] < captured_end:
            if time.monotonic() > deadline:
                self.fail(f'capture stalled before {captured_end}')
            time.sleep(0.01)


class HandoffScenarioTests(RelayCase):
    def test_takeover_revokes_blocked_write_and_preserves_stream(self):
        capacity = 4096
        relay = TerminalRelay(self.worker_command(), capacity=capacity)
        self.addCleanup(relay.close)
        first = relay.takeover()

        # Confirm the opening line; read a short second line without confirming.
        line, pos = self.read_line(first)
        self.assertEqual(line, OPENING)
        first.confirm(pos)
        self.connect()
        line, pos = self.read_line(first)
        self.assertEqual(line, SECOND)

        # The predecessor starts a long-timeout full 1 MiB input; the child
        # reads a small prefix, reports through the bypass, then pauses.
        receipt = {}

        def predecessor_write():
            try:
                first.write(b'A' * MIB, timeout=30)
            except HandoffError as error:
                receipt['error'] = error
                receipt['at'] = time.monotonic()

        writer = threading.Thread(target=predecessor_write, daemon=True)
        writer.start()
        self.assertEqual(self.ask('read 1024'), 'read 1024')
        time.sleep(0.5)  # the child paused; the 1 MiB write fills the PTY and blocks

        # Nobody reads terminal output; the child still overflows capacity.
        emit_one = 8192
        self.assertEqual(self.ask(f'emit {emit_one}'), f'emitted {emit_one}')
        end_of_emit = len(OPENING) + len(SECOND) + emit_one
        self.wait_bounds(relay, end_of_emit)
        self.assertEqual(relay.output_bounds(), (end_of_emit - capacity, end_of_emit))

        # Take over while the child is still not reading; the takeover and the
        # revoked write receipt must both come back promptly.
        started = time.monotonic()
        second = relay.takeover()
        takeover_done = time.monotonic()
        writer.join(5)
        self.assertLess(takeover_done - started, 2)
        self.assertIn('at', receipt)
        self.assertLess(receipt['at'] - started, 2)
        error = receipt['error']
        self.assertEqual(error.reason, 'superseded')
        self.assertGreater(error.written, 0)
        self.assertLess(error.written, MIB)
        print(f'[relay] receipt=superseded written={error.written} '
              f'takeover={takeover_done - started:.3f}s '
              f'receipt_at={receipt["at"] - started:.3f}s')

        # The successor cannot write or resize before catching up.
        self.assertEqual(second.catchup_end, end_of_emit)
        with self.assertRaises(HandoffError) as caught:
            second.write(b'premature')
        self.assertEqual(caught.exception.reason, 'pending_replay')
        self.assertEqual(caught.exception.written, 0)
        with self.assertRaises(HandoffError) as caught:
            second.resize(50, 120)
        self.assertEqual(caught.exception.reason, 'pending_replay')

        # The gap is reported at the actual position, then the replay bytes.
        kind, gap_start, gap_end, gap_data = second.read()
        self.assertEqual((kind, gap_start, gap_end, gap_data),
                         ('gap', len(OPENING), end_of_emit - capacity, b''))
        replay = bytearray()
        pos = gap_end
        while pos < second.catchup_end:
            kind, start, pos, data = second.read()
            self.assertEqual(kind, 'data')
            replay.extend(data)
        stream = OPENING + SECOND + bytes(range(256)) * (emit_one // 256)
        self.assertEqual(bytes(replay), stream[gap_end:end_of_emit])
        print(f'[relay] gap=({gap_start},{gap_end}) catchup_end={second.catchup_end} '
              f'replayed={len(replay)}')

        # Output past the takeover threshold does not raise the bar.
        emit_two = 300
        self.assertEqual(self.ask(f'emit {emit_two}'), f'emitted {emit_one + emit_two}')
        second.confirm(second.catchup_end)
        second.resize(50, 120)  # allowed immediately, later output unconfirmed

        # Late predecessor actions are all rejected.
        for action in (lambda: first.confirm(len(OPENING)),
                       lambda: first.write(b'late'),
                       lambda: first.resize(24, 80),
                       lambda: first.read()):
            with self.assertRaises(HandoffError) as caught:
                action()
            self.assertEqual(caught.exception.reason, 'superseded')

        # Only after the revoked-write receipt, the child resumes reading input.
        self.assertEqual(self.ask(f'read {error.written - 1024}'), f'read {error.written}')
        marker = b'NEXT-OPERATOR-MARKER\n'
        self.assertEqual(second.write(marker), len(marker))
        self.assertEqual(self.ask('expect ' + marker.hex()), 'expect ok')
        self.assertEqual(self.ask('quiescent'), 'quiescent yes')
        winsize = self.ask('winsize')
        self.assertEqual(winsize, 'winsize 50x120')
        print(f'[relay] child_prefix={error.written} marker=once '
              f'winsize={winsize.split()[1]}')

        # The child exits with tail output; a further takeover reads the
        # unconfirmed bytes and the exit tail.
        tail = f'tail={emit_one + emit_two}\n'.encode('ascii')
        final_end = end_of_emit + emit_two + len(tail)
        self.send('exit 7')
        self.assertEqual(relay.wait(), 7)
        self.wait_bounds(relay, final_end)
        third = relay.takeover()
        self.assertEqual(third.catchup_end, final_end)
        drained = bytearray()
        while True:
            kind, start, end, data = third.read()
            if kind == 'eof':
                self.assertEqual((start, end, data), (final_end, final_end, b''))
                break
            self.assertEqual(kind, 'data')
            drained.extend(data)
        expected_tail = (bytes(range(256)) * 2)[:emit_two] + tail
        self.assertEqual(bytes(drained), expected_tail)
        self.assertEqual(third.read(), ('eof', final_end, final_end, b''))
        with self.assertRaises(HandoffError) as caught:
            third.write(b'gone')
        self.assertEqual(caught.exception.reason, 'child_exited')
        with self.assertRaises(HandoffError) as caught:
            third.resize(24, 80)
        self.assertEqual(caught.exception.reason, 'child_exited')
        print(f'[relay] exit=7 eof={final_end} tail={tail!r}')

    def test_oversized_capture_chunk_keeps_ring_positions(self):
        # One 210-byte write into a 64-byte ring: the trim (146 bytes) is not
        # a multiple of the capacity, so retained bytes must still land at
        # their absolute positions.
        payload = bytes(range(256))[:210]
        command = [sys.executable, '-B', '-c',
                   f'import sys; sys.stdout.buffer.write({payload!r}); sys.stdout.flush()']
        with TerminalRelay(command, capacity=64) as relay:
            handle = relay.takeover()
            self.assertEqual(handle.read(), ('gap', 0, 146, b''))
            self.assertEqual(handle.read(), ('data', 146, 210, payload[146:]))
            self.assertEqual(handle.read()[0], 'eof')
            self.assertEqual(relay.output_bounds(), (146, 210))

    def test_unconfirmed_output_replays_and_overconfirm_is_rejected(self):
        command = [sys.executable, '-B', '-c', 'print("alpha"); print("beta")']
        with TerminalRelay(command, capacity=1024) as relay:
            first = relay.takeover()
            seen = bytearray()
            while True:
                kind, start, end, data = first.read()
                if kind == 'eof':
                    break
                seen.extend(data)
            self.assertEqual(bytes(seen), b'alpha\nbeta\n')

            # Bytes handed over but never confirmed are replayed to the next
            # operator; unread output cannot be confirmed early.
            second = relay.takeover()
            self.assertEqual(second.read(5), ('data', 0, 5, b'alpha'))
            with self.assertRaises(ValueError):
                second.confirm(6)
            second.confirm(5)
            second.confirm(5)  # re-reporting the current value is fine
            with self.assertRaises(ValueError):
                second.confirm(4)
            self.assertEqual(second.read(), ('data', 5, 11, b'\nbeta\n'))
            kind, start, end, data = second.read()
            self.assertEqual(kind, 'eof')


class HandoffStateTests(RelayCase):
    def test_argument_validation(self):
        for kwargs in ({'capacity': 0}, {'capacity': 65537}, {'capacity': True},
                       {'capacity': 1.5}, {'capacity': 64, 'rows': 0},
                       {'capacity': 64, 'columns': 65536}):
            with self.assertRaises(ValueError):
                TerminalRelay(SLEEPER, **kwargs)
        relay = TerminalRelay(SLEEPER, capacity=64)
        self.addCleanup(relay.close)
        handle = relay.takeover()
        for bad in (0, 4097, 1.5, True):
            with self.assertRaises(ValueError):
                handle.read(bad)
        for bad in (-1, 31, float('nan'), float('inf'), '2'):
            with self.assertRaises(ValueError):
                handle.read(timeout=bad)
            with self.assertRaises(ValueError):
                handle.write(b'A', timeout=bad)
            with self.assertRaises(ValueError):
                relay.wait(timeout=bad)
        for bad in (1.5, '3'):
            with self.assertRaises(ValueError):
                handle.confirm(bad)
        with self.assertRaises(ValueError):
            handle.confirm(-1)
        for bad in (b'', b'A' * (MIB + 1), 'text', 12):
            with self.assertRaises(ValueError):
                handle.write(bad)
        with self.assertRaises(ValueError):
            handle.resize(0, 80)
        with self.assertRaises(ValueError):
            handle.resize(24, 100000)

    def test_closed_rejects_everything_and_close_is_repeatable(self):
        relay = TerminalRelay(SLEEPER, capacity=64)
        handle = relay.takeover()
        relay.close()
        relay.close()
        for action in (relay.takeover, relay.output_bounds, relay.wait,
                       handle.read, lambda: handle.confirm(0),
                       lambda: handle.write(b'x'), lambda: handle.resize(24, 80)):
            with self.assertRaises(HandoffError) as caught:
                action()
            self.assertEqual(caught.exception.reason, 'closed')

    def test_input_timeout_reports_delivered_prefix(self):
        relay = TerminalRelay(SLEEPER, capacity=64)
        self.addCleanup(relay.close)
        handle = relay.takeover()
        started = time.monotonic()
        with self.assertRaises(HandoffError) as caught:
            handle.write(b'A' * MIB, timeout=0.4)
        self.assertEqual(caught.exception.reason, 'input_timeout')
        self.assertGreater(caught.exception.written, 0)
        self.assertLess(caught.exception.written, MIB)
        self.assertGreaterEqual(time.monotonic() - started, 0.4)

    def test_unread_capture_stays_within_memory_budget(self):
        import tracemalloc

        relay = TerminalRelay(self.worker_command(), capacity=65536)
        self.addCleanup(relay.close)
        handle = relay.takeover()
        self.wait_bounds(relay, len(OPENING))
        self.connect()
        self.wait_bounds(relay, len(OPENING) + len(SECOND))

        # Preset the old input: a blocked 1 MiB write from the predecessor.
        receipt = {}

        def preset_write():
            try:
                handle.write(b'A' * MIB, timeout=30)
            except HandoffError as error:
                receipt['error'] = error

        writer = threading.Thread(target=preset_write, daemon=True)
        writer.start()
        self.assertEqual(self.ask('read 1024'), 'read 1024')
        time.sleep(0.3)  # the old input is now preset and blocked

        captured_before = relay.output_bounds()[1]
        tracemalloc.start()
        try:
            base, _ = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            eight_mib = 8 * MIB
            self.assertEqual(self.ask(f'emit {eight_mib}'), f'emitted {eight_mib}')
            self.wait_bounds(relay, captured_before + eight_mib)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        growth = peak - base
        print(f'[relay] captured=8MiB unread, python heap peak growth={growth} bytes')
        self.assertLessEqual(growth, 4 * MIB)

        relay.takeover()  # revokes the preset write so the thread can exit
        writer.join(5)
        self.assertEqual(receipt['error'].reason, 'superseded')


if __name__ == '__main__':
    unittest.main()
