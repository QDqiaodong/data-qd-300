"""Acceptance and regression tests for terminal_gateway.DiagnosticGateway.

The main scenario mirrors the task's acceptance script: a parked candidate
probe, a fire-and-forget legacy submit, a failed probe upgrade, a successful
upgrade while the legacy diagnostic writes a 128 KiB burst on its real PTY,
then table/identity/slot semantics and the final tail/exit result.
"""
import base64
import json
import os
import signal
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from terminal_gateway import (
    DiagnosticGateway,
    GatewayUpdateError,
    MAX_RECORDS,
)

PROJECT = Path(__file__).resolve().parent
FIXTURE = [sys.executable, '-B', str(PROJECT / 'gateway_fixture.py')]
MISSING = ['/nonexistent/gateway-diagnostic-binary-xyz']
BURST = 128 * 1024
OUTPUT_LIMIT = 4096
TAIL = 'LEGACY-TAIL-7-MARKER\n'


def wait_until(description, predicate, timeout=15.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f'timed out waiting for: {description}')
        time.sleep(interval)


def wait_file(path, timeout=10.0):
    return wait_until(f'file {path}', lambda: Path(path).exists(), timeout=timeout)


def read_pid(path):
    try:
        return int(Path(path).read_text().strip().split()[0])
    except (FileNotFoundError, ValueError, IndexError):
        return 0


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


def peer_server_pid(address):
    """PID of the process serving a connection on the Unix socket."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect(address)
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                              struct.calcsize('iii'))
        pid, _uid, _gid = struct.unpack('iii', raw)
        return pid
    finally:
        sock.close()


def gw_call(address, payload, timeout=20.0):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(address)
        sock.sendall(json.dumps(payload, separators=(',', ':')).encode('utf-8') + b'\n')
        buf = b''
        while b'\n' not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        if not buf:
            raise ConnectionError('empty response')
        return json.loads(buf.split(b'\n', 1)[0].decode('utf-8'))
    finally:
        sock.close()


def gw_fire_and_forget(address, payload):
    """Write the frame and close immediately, as a client that disconnects
    before (or without) reading the receipt."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        sock.connect(address)
        sock.sendall(json.dumps(payload, separators=(',', ':')).encode('utf-8') + b'\n')
    finally:
        sock.close()


def wait_status(address, request_id, timeout=20.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = gw_call(address, {'op': 'status', 'request_id': request_id})
        if last.get('state') == 'finished':
            return last
        time.sleep(0.02)
    raise AssertionError(f'status {request_id} never finished: {last!r}')


def fixture_processes(mode=None):
    own = os.getpid()
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdigit() or int(entry) == own:
            continue
        pid = int(entry)
        try:
            with open(f'/proc/{pid}/cmdline', 'rb') as handle:
                raw = handle.read()
            with open(f'/proc/{pid}/status') as handle:
                status = handle.read()
        except OSError:
            continue
        argv = raw.split(b'\x00')
        if not any(part.endswith(b'gateway_fixture.py') for part in argv):
            continue
        if '\nState:\tZ' in status:
            continue
        if mode is not None:
            if len(argv) < 2 or argv[1].decode('utf-8', 'replace') != mode:
                continue
        found.append(pid)
    return found


class ReplaceRunner:
    """Run gw.replace in a background thread and capture verdict/exception."""

    def __init__(self, gw, commands, probe, timeout=30):
        self.gw = gw
        self.commands = commands
        self.probe = probe
        self.timeout = timeout
        self.box = {}
        self.thread = threading.Thread(target=self._run, name='replace-runner',
                                      daemon=True)

    def _run(self):
        try:
            self.box['result'] = self.gw.replace(
                self.commands, probe=self.probe, timeout=self.timeout)
        except BaseException as exc:  # captured for assertions
            self.box['error'] = exc

    def start(self):
        self.thread.start()
        return self

    def join(self, timeout=30):
        self.thread.join(timeout)
        if self.thread.is_alive():
            raise AssertionError('replace thread did not finish')


class GatewayCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='gw-test-')
        self.addCleanup(self.tmp.cleanup)
        self.trace = []

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def note(self, message):
        stamped = f'{time.strftime("%H:%M:%S")} {message}'
        self.trace.append(stamped)
        print(f'[gateway] {stamped}')

    def fixture(self, mode, *args):
        return FIXTURE + [mode, *[str(a) for a in args]]

    def wait_slots_free(self, gw, timeout=10.0):
        wait_until('global running slots released',
                   lambda: gw._slots._active_count == 0, timeout=timeout)

    def assert_no_fixture_leftovers(self):
        leaked = fixture_processes()
        if leaked:
            wait_until('fixture leftovers exit',
                       lambda: not fixture_processes(), timeout=3.0)
        self.assertEqual(fixture_processes(), [],
                         f'gateway fixture processes leaked: {fixture_processes()}')


class AcceptanceScenarioTests(GatewayCase):
    """The exact end-to-end acceptance flow from the task statement."""

    def test_hot_replace_preserves_legacy_diagnostic_and_records(self):
        gw_dir = Path(self.path('instance'))
        gw_dir.mkdir()
        legacy_pid_file = self.path('legacy.pid')
        legacy_log = self.path('legacy.start.log')
        burst_done = self.path('burst.done')
        legacy_trigger = self.path('legacy.exit')
        ready1, release1 = self.path('probe1.ready'), self.path('probe1.release')
        ready2, release2 = self.path('probe2.ready'), self.path('probe2.release')

        legacy_argv = self.fixture(
            'legacy-pump', legacy_pid_file, legacy_log, BURST,
            burst_done, legacy_trigger, TAIL, 7)
        v1 = {'legacy': legacy_argv}
        health_argv = self.fixture('health', 'health-v2-CONTENT')
        v2 = {'health': health_argv}

        gw = DiagnosticGateway(str(gw_dir), v1,
                               max_running=1, output_limit=OUTPUT_LIMIT)
        self.addCleanup(gw.close)
        active1 = gw.active()
        p1 = active1['pid']
        self.assertEqual(active1, {'generation': 1, 'pid': p1})
        self.assertGreater(p1, 0)
        self.assertTrue(os.path.exists(gw.address))
        self.assertEqual(peer_server_pid(gw.address), p1)
        self.note(f'initial active gen=1 control_pid={p1} address={gw.address}')

        # ---- Upgrade attempt 1: candidate parks in the probe fixture ----
        probe1 = self.fixture('probe-park', ready1, release1, 7)
        rt1 = ReplaceRunner(gw, v1, probe1, timeout=30).start()
        wait_file(ready1)
        probe1_pid = read_pid(ready1)
        self.assertTrue(pid_alive(probe1_pid))
        self.note(f'gen-2 candidate parked; probe pid={probe1_pid}')

        # Submit legacy through the original socket; client disconnects at once.
        gw_fire_and_forget(gw.address,
                           {'op': 'submit', 'request_id': 'legacy-1', 'name': 'legacy'})
        legacy_pid = wait_until('legacy startup pid record',
                                lambda: read_pid(legacy_pid_file) or None, timeout=10)
        wait_until('legacy start log has one record',
                   lambda: Path(legacy_log).exists()
                   and Path(legacy_log).read_text().count('started pid=') == 1)
        self.assertTrue(pid_alive(legacy_pid))
        status = gw_call(gw.address, {'op': 'status', 'request_id': 'legacy-1'})
        self.assertEqual(status, {'ok': True, 'generation': 1,
                                  'pid': legacy_pid, 'state': 'running'})
        self.note(f'legacy accepted gen=1 diagnostic_pid={legacy_pid} '
                  f'after write-and-disconnect')

        # Release the parked probe with a non-zero status -> upgrade fails.
        Path(release1).touch()
        rt1.join(30)
        self.assertIn('error', rt1.box, rt1.box)
        err = rt1.box['error']
        self.assertIsInstance(err, GatewayUpdateError)
        self.assertEqual(err.reason, 'probe_failed')
        c2 = err.candidate_pid
        self.assertIsNotNone(c2)
        self.assertNotEqual(c2, p1)
        wait_until('failed candidate control reaped', lambda: not pid_alive(c2))
        wait_until('failed probe reaped', lambda: not pid_alive(probe1_pid))
        self.assertEqual(gw.active(), active1)
        self.assertEqual(peer_server_pid(gw.address), p1)
        self.assertTrue(os.path.exists(gw.address))
        self.assertEqual(gw_call(gw.address,
                                  {'op': 'status', 'request_id': 'legacy-1'})['state'],
                         'running')
        self.note(f'probe exited non-zero -> probe_failed candidate_pid={c2} '
                  f'reaped; active stays gen=1 pid={p1}; address unchanged')

        # ---- Upgrade attempt 2: successful probe, parked while we resend ----
        probe2 = self.fixture('probe-park', ready2, release2, 0)
        rt2 = ReplaceRunner(gw, v2, probe2, timeout=30).start()
        wait_file(ready2)
        probe2_pid = read_pid(ready2)

        # Same request id+name resent during the park: original receipt.
        receipt = gw_call(gw.address,
                          {'op': 'submit', 'request_id': 'legacy-1', 'name': 'legacy'})
        self.assertEqual(receipt, {'ok': True, 'generation': 1, 'pid': legacy_pid})

        # The legacy diagnostic writes its 128 KiB burst on the real PTY;
        # background capture must advance while the probe is still waiting.
        wait_file(burst_done, timeout=20)
        record = gw._records['legacy-1']
        wait_until('PTY capture advanced through the 128 KiB burst during probe',
                   lambda: record.job._captured_end >= BURST, timeout=10)
        self.assertEqual(record.job._captured_end, BURST)
        self.assertTrue(pid_alive(legacy_pid))
        self.assertTrue(rt2.thread.is_alive())
        self.assertTrue(pid_alive(probe2_pid))
        self.note(f'during gen-3 probe park: legacy_pid={legacy_pid} '
                  f'captured={record.job._captured_end}B; duplicate resend '
                  f'returned original receipt; replace still pending')

        # Release the successful probe and let the switch complete.
        Path(release2).touch()
        rt2.join(30)
        self.assertNotIn('error', rt2.box, rt2.box.get('error'))
        info = rt2.box['result']
        self.assertEqual(info['generation'], 3)  # gen 2 consumed by the failure
        c3 = info['pid']
        self.assertGreater(c3, 0)
        self.assertNotEqual(c3, p1)
        wait_until('old control process really exited and was reaped',
                   lambda: not pid_alive(p1), timeout=10)
        self.assertTrue(pid_alive(c3))
        self.assertEqual(gw.active(), {'generation': 3, 'pid': c3})
        self.assertEqual(peer_server_pid(gw.address), c3)
        self.note(f'probe exited 0 -> switched to gen=3 control_pid={c3}; '
                  f'old control pid={p1} reaped; same socket path served by {c3}')

        # ---- New table: legacy removed; identity records survive ----
        new_name = gw_call(gw.address,
                           {'op': 'submit', 'request_id': 'legacy-new', 'name': 'legacy'})
        self.assertEqual(new_name, {'ok': False, 'reason': 'unknown_name'})

        again = gw_call(gw.address,
                        {'op': 'submit', 'request_id': 'legacy-1', 'name': 'legacy'})
        self.assertEqual(again, {'ok': True, 'generation': 1, 'pid': legacy_pid})
        self.assertEqual(Path(legacy_log).read_text().count('started pid='), 1)
        self.note('v2 table deleted legacy: new id -> unknown_name; old id '
                  'receipt stable; diagnostic start records = 1')

        # Shared global slot (max_running=1) is still held by the gen-1 legacy.
        busy = gw_call(gw.address,
                       {'op': 'submit', 'request_id': 'health-busy', 'name': 'health'})
        self.assertEqual(busy, {'ok': False, 'reason': 'busy'})
        conflict = gw_call(gw.address,
                           {'op': 'submit', 'request_id': 'legacy-1', 'name': 'health'})
        self.assertEqual(conflict, {'ok': False, 'reason': 'id_conflict'})
        self.note('admission rejections under v2: health -> busy (legacy holds '
                  'the shared slot); legacy-1/health -> id_conflict')

        # Let legacy write its pre-exit tail and exit with code 7.
        Path(legacy_trigger).touch()
        final = wait_status(gw.address, 'legacy-1', timeout=20)
        self.assertEqual(final['state'], 'finished')
        self.assertEqual(final['exit_code'], 7)
        raw = base64.b64decode(final['output_b64'])
        self.assertEqual(len(raw), OUTPUT_LIMIT)
        tail_bytes = TAIL.encode('ascii')
        self.assertTrue(raw.endswith(tail_bytes), raw[-32:])
        expected_total = BURST + len(tail_bytes)
        self.assertEqual(final['dropped_bytes'], expected_total - OUTPUT_LIMIT)
        pattern = bytes((i * 7 + 3) % 256 for i in range(BURST))
        kept_burst = OUTPUT_LIMIT - len(tail_bytes)
        self.assertEqual(raw[:kept_burst], pattern[BURST - kept_burst:])
        wait_until('legacy diagnostic reaped', lambda: not pid_alive(legacy_pid))
        repeat = gw_call(gw.address,
                         {'op': 'status', 'request_id': 'legacy-1'})
        self.assertEqual(repeat, final)
        self.note(f'legacy final: pid={legacy_pid} exit_code={final["exit_code"]} '
                  f'retained={len(raw)}B dropped={final["dropped_bytes"]}B '
                  f'tail={raw[-len(tail_bytes):]!r}')

        # Slot released -> the v2 health argv runs and prints new content.
        self.wait_slots_free(gw)
        health = gw_call(gw.address,
                         {'op': 'submit', 'request_id': 'health-after', 'name': 'health'})
        self.assertTrue(health['ok'], health)
        self.assertEqual(health['generation'], 3)
        health_result = wait_status(gw.address, 'health-after', timeout=15)
        self.assertEqual(health_result['exit_code'], 0)
        self.assertEqual(base64.b64decode(health_result['output_b64']),
                         b'health-v2-CONTENT\n')
        self.note(f'slot free -> health admitted by gen3 argv pid={health["pid"]} '
                  f'output={base64.b64decode(health_result["output_b64"])!r}')

        # A busy rejection retained no id: the same id can be submitted now.
        self.wait_slots_free(gw)
        retry_busy = gw_call(gw.address,
                             {'op': 'submit', 'request_id': 'health-busy', 'name': 'health'})
        self.assertTrue(retry_busy['ok'], retry_busy)
        retry_result = wait_status(gw.address, 'health-busy', timeout=15)
        self.assertEqual(retry_result['state'], 'finished')
        self.assertEqual(base64.b64decode(retry_result['output_b64']),
                         b'health-v2-CONTENT\n')
        self.note('previously busy request id is reusable after slot release')

        gw.close()
        self.assertFalse(os.path.exists(gw.address))
        self.assert_no_fixture_leftovers()
        self.note('close() reaped diagnostics/probes/control and removed socket')
        print('\n'.join(f'    {line}' for line in self.trace))


class ValidationTests(GatewayCase):
    def test_constructor_validation(self):
        good = {'a': [sys.executable, '-B', '-c', 'print(1)']}
        for bad in (0, 9, True, 1.5, '2'):
            with self.assertRaises(ValueError):
                DiagnosticGateway(self.path('d'), good, max_running=bad)
        for bad in (0, 65537, False, 2.0, None):
            with self.assertRaises(ValueError):
                DiagnosticGateway(self.path('d'), good, output_limit=bad)
        with self.assertRaises(ValueError):
            DiagnosticGateway('/nonexistent/gw-directory-xyz', good)
        file_path = self.path('not-a-dir')
        Path(file_path).write_text('x')
        with self.assertRaises(ValueError):
            DiagnosticGateway(file_path, good)

    def test_command_table_validation(self):
        d = self.path('d'); Path(d).mkdir()
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {f'n{i}': ['/bin/true'] for i in range(33)})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {'': ['/bin/true']})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {'x' * 65: ['/bin/true']})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {'a': []})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {'a': ['x'] * 33})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {'a': ['']})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {'a': ['x' * 4097]})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, {'a': ['bad\x00arg']})
        with self.assertRaises(ValueError):
            DiagnosticGateway(d, 'not-a-table')
        # Sequence of (name, argv) pairs is accepted too.
        gw = DiagnosticGateway(d, [('ok', ['/bin/true'])], max_running=1)
        self.addCleanup(gw.close)
        self.assertEqual(gw.active()['generation'], 1)

    def test_replace_parameter_validation_and_generation_accounting(self):
        d = self.path('d'); Path(d).mkdir()
        gw = DiagnosticGateway(d, {'a': ['/bin/true']}, max_running=1)
        self.addCleanup(gw.close)
        bad_tables = [{}, {'n' * 65: ['/bin/true']},
                      {f'n{i}': ['/bin/true'] for i in range(33)}]
        for table in bad_tables:
            with self.assertRaises(ValueError):
                gw.replace(table, probe=['/bin/true'])
        for bad_probe in ([], [''], ['a'] * 33, ['x' * 4097], ['bad\x00']):
            with self.assertRaises(ValueError):
                gw.replace({'a': ['/bin/true']}, probe=bad_probe)
        for bad_timeout in (-1, 31, float('nan'), float('inf'), '2', True, None):
            with self.assertRaises(ValueError):
                gw.replace({'a': ['/bin/true']}, probe=['/bin/true'],
                           timeout=bad_timeout)
        # Invalid management calls consume no generation number: the first
        # legal attempt is still generation 2.
        info = gw.replace({'b': ['/bin/true']},
                          probe=[sys.executable, '-B', '-c', 'import sys; sys.exit(0)'],
                          timeout=5)
        self.assertEqual(info['generation'], 2)
        self.assertEqual(gw.active(), info)

    def test_eight_attempt_cap(self):
        d = self.path('d'); Path(d).mkdir()
        gw = DiagnosticGateway(d, {'a': ['/bin/true']}, max_running=1)
        self.addCleanup(gw.close)
        ok_probe = [sys.executable, '-B', '-c', 'import sys; sys.exit(0)']
        for i in range(8):
            info = gw.replace({f'n{i}': ['/bin/true']}, probe=ok_probe, timeout=5)
            self.assertEqual(info['generation'], i + 2)
        with self.assertRaises(ValueError):
            gw.replace({'last': ['/bin/true']}, probe=ok_probe, timeout=5)


class ProtocolTests(GatewayCase):
    def setUp(self):
        super().setUp()
        self.gw_dir = Path(self.path('gw')); self.gw_dir.mkdir()
        self.gw = DiagnosticGateway(str(self.gw_dir), {
            'echo': [sys.executable, '-B', '-c',
                     'import sys; print("echo-ok")'],
            'sleep': self.fixture('sleep', 2),
            'broken': MISSING,
        }, max_running=8, output_limit=1024)
        self.addCleanup(self.gw.close)
        self.addCleanup(self.assert_no_fixture_leftovers)
        self.address = self.gw.address

    def test_malformed_and_oversized_frames_are_invalid(self):
        cases = [
            b'not json\n',
            b'[1,2,3]\n',
            b'"a string"\n',
            b'42\n',
            b'{}\n',
            json.dumps({'op': 'frobnicate'}).encode() + b'\n',
            json.dumps({'op': 'submit', 'request_id': 'r'}).encode() + b'\n',
            json.dumps({'op': 'submit', 'request_id': 1, 'name': 'echo'}).encode() + b'\n',
            json.dumps({'op': 'submit', 'request_id': 'r', 'name': 7}).encode() + b'\n',
            json.dumps({'op': 'submit', 'request_id': '', 'name': 'echo'}).encode() + b'\n',
            json.dumps({'op': 'submit', 'request_id': 'x' * 65, 'name': 'echo'}).encode() + b'\n',
            json.dumps({'op': 'status', 'request_id': ''}).encode() + b'\n',
            json.dumps({'op': 'submit', 'request_id': 'r', 'name': 'echo', 'x': 1}).encode() + b'\n',
        ]
        for frame in cases:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(10)
            try:
                sock.connect(self.address)
                sock.sendall(frame)
                buf = b''
                while b'\n' not in buf:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                reply = json.loads(buf.split(b'\n', 1)[0])
                self.assertEqual(reply, {'ok': False, 'reason': 'invalid_request'},
                                 f'frame {frame[:60]!r} -> {reply}')
            finally:
                sock.close()
        # Frame exceeding 4096 bytes including the newline.
        big = (b'{"op":"submit","request_id":"' + b'a' * 4100
               + b'","name":"echo"}\n')
        self.assertGreater(len(big), 4096)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        try:
            sock.connect(self.address)
            sock.sendall(big)
            reply = json.loads(sock.recv(4096).split(b'\n', 1)[0])
            self.assertEqual(reply, {'ok': False, 'reason': 'invalid_request'})
        finally:
            sock.close()
        # No valid record was created by any invalid frame.
        self.assertEqual(self.gw._records, {})

    def test_unknown_status(self):
        reply = gw_call(self.address, {'op': 'status', 'request_id': 'ghost'})
        self.assertEqual(reply, {'ok': False, 'reason': 'unknown_request'})

    def test_start_failed_keeps_no_id_or_slot_and_id_is_retryable(self):
        bad = gw_call(self.address,
                      {'op': 'submit', 'request_id': 'bad1', 'name': 'broken'})
        self.assertEqual(bad, {'ok': False, 'reason': 'start_failed'})
        self.assertNotIn('bad1', self.gw._records)
        self.assertNotIn('bad1', self.gw._pending)
        self.assertEqual(self.gw._slots._active_count, 0)
        # The same id may be resubmitted with a working name.
        ok = gw_call(self.address,
                     {'op': 'submit', 'request_id': 'bad1', 'name': 'echo'})
        self.assertTrue(ok['ok'], ok)
        result = wait_status(self.address, 'bad1', timeout=15)
        self.assertEqual(result['state'], 'finished')
        self.assertEqual(result['exit_code'], 0)
        self.assertEqual(base64.b64decode(result['output_b64']), b'echo-ok\n')
        # The failed name never created a record or process.
        self.assertEqual(self.gw._slots._active_count, 0)

    def test_eight_concurrent_connections_all_served(self):
        ids = [f'c{i}' for i in range(8)]
        results = [None] * 8
        barrier = threading.Barrier(8)

        def worker(index):
            barrier.wait()
            results[index] = gw_call(
                self.address,
                {'op': 'submit', 'request_id': ids[index], 'name': 'echo'},
                timeout=20)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        for index, reply in enumerate(results):
            self.assertTrue(reply['ok'], f'c{index}: {reply}')
            self.assertEqual(reply['generation'], 1)
        for request_id in ids:
            result = wait_status(self.address, request_id, timeout=15)
            self.assertEqual(result['exit_code'], 0)
            self.assertEqual(base64.b64decode(result['output_b64']), b'echo-ok\n')
        # Concurrent status reads of one finished record are equal.
        snapshots = [gw_call(self.address, {'op': 'status', 'request_id': ids[0]})
                     for _ in range(8)]
        for snapshot in snapshots[1:]:
            self.assertEqual(snapshot, snapshots[0])

    def test_concurrent_submits_share_slot_budget_and_busy_ids_are_retryable(self):
        slot_dir = self.gw_dir / 'slot'
        slot_dir.mkdir()
        gw = DiagnosticGateway(str(slot_dir), {'sleep': self.fixture('sleep', 2)},
                              max_running=2, output_limit=256)
        self.addCleanup(gw.close)
        address = gw.address
        outcomes = {}
        lock = threading.Lock()
        barrier = threading.Barrier(6)

        def worker(index):
            barrier.wait()
            reply = gw_call(address,
                            {'op': 'submit', 'request_id': f's{index}', 'name': 'sleep'},
                            timeout=20)
            with lock:
                outcomes[index] = reply

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        ok_indices = sorted(i for i, r in outcomes.items() if r.get('ok'))
        busy_indices = sorted(i for i, r in outcomes.items()
                              if r == {'ok': False, 'reason': 'busy'})
        self.assertEqual(len(ok_indices), 2, outcomes)
        self.assertEqual(len(busy_indices), 4, outcomes)
        for index in ok_indices:
            self.assertGreater(outcomes[index]['pid'], 0)
            wait_status(address, f's{index}', timeout=15)
        self.wait_slots_free(gw)
        # A busy rejection retained no id: retry one rejected id successfully.
        retry_id = f's{busy_indices[0]}'
        retry = gw_call(address, {'op': 'submit', 'request_id': retry_id, 'name': 'sleep'})
        self.assertTrue(retry['ok'], retry)
        result = wait_status(address, retry_id, timeout=15)
        self.assertEqual(result['state'], 'finished')
        self.wait_slots_free(gw)


class UpgradeFailureTests(GatewayCase):
    def test_probe_timeout_reclaims_candidate_and_probe(self):
        gw_dir = Path(self.path('gw')); gw_dir.mkdir()
        gw = DiagnosticGateway(str(gw_dir), {'a': ['/bin/true']}, max_running=1)
        self.addCleanup(gw.close)
        before = gw.active()
        probe = self.fixture('sleep', 30)
        started = time.monotonic()
        with self.assertRaises(GatewayUpdateError) as caught:
            gw.replace({'a': ['/bin/true']}, probe=probe, timeout=1)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 10.0)
        err = caught.exception
        self.assertEqual(err.reason, 'probe_timeout')
        cpid = err.candidate_pid
        self.assertIsNotNone(cpid)
        wait_until('timeout candidate reaped', lambda: not pid_alive(cpid))
        wait_until('timeout probe (sleep fixture) reaped',
                   lambda: not fixture_processes('sleep'), timeout=5)
        self.assertEqual(gw.active(), before)
        self.assertTrue(os.path.exists(gw.address))
        self.note(f'probe_timeout after {elapsed:.1f}s candidate={cpid} reaped; '
                  f'active unchanged {before}')

    def test_candidate_start_failure_reports_start_failed_none_pid(self):
        gw_dir = Path(self.path('gw')); gw_dir.mkdir()
        gw = DiagnosticGateway(str(gw_dir), {'a': ['/bin/true']}, max_running=1)
        self.addCleanup(gw.close)
        with mock.patch('terminal_gateway.subprocess.Popen',
                        side_effect=OSError('simulated exec failure')):
            with self.assertRaises(GatewayUpdateError) as caught:
                gw.replace({'a': ['/bin/true']}, probe=['/bin/true'], timeout=2)
        self.assertEqual(caught.exception.reason, 'start_failed')
        self.assertIsNone(caught.exception.candidate_pid)
        self.assertEqual(gw.active()['generation'], 1)


class CapacityTests(GatewayCase):
    def test_sixty_four_records_then_capacity(self):
        gw_dir = Path(self.path('gw')); gw_dir.mkdir()
        gw = DiagnosticGateway(str(gw_dir), {'ok': ['/bin/true']},
                               max_running=8, output_limit=256)
        self.addCleanup(gw.close)
        self.addCleanup(self.assert_no_fixture_leftovers)
        for index in range(MAX_RECORDS):
            reply = gw_call(gw.address,
                            {'op': 'submit', 'request_id': f'cap{index}', 'name': 'ok'})
            self.assertTrue(reply['ok'], f'cap{index}: {reply}')
            wait_status(gw.address, f'cap{index}', timeout=10)
        self.assertEqual(len(gw._records), MAX_RECORDS)
        overflow = gw_call(gw.address,
                           {'op': 'submit', 'request_id': 'cap-overflow', 'name': 'ok'})
        self.assertEqual(overflow, {'ok': False, 'reason': 'capacity'})
        # Finished records stay readable and repeatable.
        first = gw_call(gw.address, {'op': 'status', 'request_id': 'cap0'})
        self.assertEqual(first['state'], 'finished')
        self.assertEqual(gw_call(gw.address,
                                 {'op': 'status', 'request_id': 'cap0'}), first)


class CloseTests(GatewayCase):
    def test_context_manager_removes_socket_and_reaps_control(self):
        gw_dir = Path(self.path('gw')); gw_dir.mkdir()
        with DiagnosticGateway(str(gw_dir), {'a': ['/bin/true']}, max_running=1) as gw:
            p1 = gw.active()['pid']
            reply = gw_call(gw.address,
                            {'op': 'submit', 'request_id': 'x1', 'name': 'a'})
            self.assertTrue(reply['ok'])
            wait_status(gw.address, 'x1', timeout=10)
            address = gw.address
        self.assertFalse(os.path.exists(address))
        wait_until('control process reaped after context exit',
                   lambda: not pid_alive(p1), timeout=10)
        self.assertEqual([p for p in os.listdir('/proc')
                          if p.isdigit() and _cmdline_has(p, 'terminal_gateway.py')],
                         [])

    def test_close_kills_long_diagnostic_and_is_idempotent(self):
        gw_dir = Path(self.path('gw')); gw_dir.mkdir()
        pid_file = self.path('long.pid')
        long_cmd = [sys.executable, '-B', '-c',
                    f'import os,time; open({pid_file!r},"w").write(str(os.getpid())); '
                    f'time.sleep(30)']
        gw = DiagnosticGateway(str(gw_dir), {'long': long_cmd}, max_running=1)
        address = gw.address
        p1 = gw.active()['pid']
        reply = gw_call(address, {'op': 'submit', 'request_id': 'long1', 'name': 'long'})
        self.assertTrue(reply['ok'], reply)
        diag_pid = wait_until('long diagnostic pid file',
                              lambda: read_pid(pid_file) or None)
        self.assertTrue(pid_alive(diag_pid))
        gw.close()
        gw.close()  # idempotent
        self.assertFalse(os.path.exists(address))
        wait_until('long diagnostic killed and reaped',
                   lambda: not pid_alive(diag_pid), timeout=8)
        wait_until('control process reaped', lambda: not pid_alive(p1), timeout=8)
        self.note(f'close reaped long diagnostic pid={diag_pid} and control pid={p1}')


def _cmdline_has(pid, fragment):
    try:
        with open(f'/proc/{pid}/cmdline', 'rb') as handle:
            raw = handle.read()
    except OSError:
        return False
    return any(part.endswith(fragment.encode()) for part in raw.split(b'\x00'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
