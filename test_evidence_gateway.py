"""Acceptance and regression tests for the DiagnosticGateway evidence chain.

Covers the two task acceptance flows:

1. A real-PTY diagnostic prints past the tail limit and writes a full budget
   of binary evidence; a partial reader closes without confirming, so a
   full-budget B is refused (and never starts); a legacy no-evidence submit
   still runs; A is reopened, fully read and hashed; a concurrent partial
   reader coexists with confirmation; new opens are rejected after confirm
   while open handles keep reading; quota releases only after confirm plus
   the last handle close, after which B retries under the same id and runs
   exactly once (verified from the fixture start log).

2. Short fixtures preserve the real exit code and exact PTY tail for an
   evidence body exactly at the limit (publishable), one byte over
   (``overflow``) and a declared length larger than the actual write
   (``invalid_evidence``); failures publish no half body and refund the
   reservation; partial/unmatched credentials cannot release quota.

Plus frame/identity rules, reader limits/receipts, closed semantics,
replace survival and concurrent budget accounting.
"""
import base64
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import evidence_fixture
from terminal_gateway import (
    DiagnosticGateway,
    EvidenceError,
    EVIDENCE_MAX_READERS,
    EVIDENCE_LIMIT_MAX,
    EVIDENCE_BUDGET_MAX,
)

PROJECT = Path(__file__).resolve().parent
PY = sys.executable
EF = [PY, '-B', str(PROJECT / 'evidence_fixture.py')]
GF = [PY, '-B', str(PROJECT / 'gateway_fixture.py')]

MEB = 1 << 20
KIB = 1 << 10


def wait_until(description, predicate, timeout=20.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f'timed out waiting for: {description}')
        time.sleep(interval)


def gw_call(address, payload, timeout=30.0):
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
            raise ConnectionError('empty gateway response')
        return json.loads(buf.split(b'\n', 1)[0].decode('utf-8'))
    finally:
        sock.close()


def wait_status(address, request_id, timeout=30.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = gw_call(address, {'op': 'status', 'request_id': request_id})
        if last.get('state') == 'finished':
            return last
        time.sleep(0.02)
    raise AssertionError(f'status {request_id} never finished: {last!r}')


def read_text(path):
    try:
        return Path(path).read_text()
    except OSError:
        return ''


def count_started(log_path, tag=None):
    text = read_text(log_path)
    lines = [line for line in text.splitlines() if line.startswith('started ')]
    if tag is not None:
        lines = [line for line in lines if f'tag={tag} ' in line]
    return len(lines)


def evidence_argv(tag, pid_file, start_log, burst, tail, code, mode, size,
                  declared=None):
    argv = EF + ['evidence-pump', tag, str(pid_file), str(start_log),
                 str(burst), tail, str(code), mode, str(size)]
    if declared is not None:
        argv.append(str(declared))
    return argv


def scan_fixture_processes(suffix):
    own = os.getpid()
    found = []
    for entry in os.listdir('/proc'):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == own:
            continue
        try:
            with open(f'/proc/{pid}/cmdline', 'rb') as handle:
                argv = handle.read().split(b'\x00')
            with open(f'/proc/{pid}/status', 'r') as handle:
                status = handle.read()
        except OSError:
            continue
        if any(part.endswith(suffix.encode()) for part in argv) \
                and '\nState:\tZ' not in status:
            found.append(pid)
    return found


class EvidenceCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='ev-test-')
        self.addCleanup(self.tmp.cleanup)
        self.trace = []

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def note(self, message):
        stamped = f'{time.strftime("%H:%M:%S")} {message}'
        self.trace.append(stamped)
        print(f'[evidence] {stamped}')

    def make_gw(self, commands, *, max_running=2, output_limit=4096,
                evidence_budget=0, dirname='gw'):
        gw_dir = Path(self.path(dirname))
        gw_dir.mkdir()
        gw = DiagnosticGateway(str(gw_dir), commands, max_running=max_running,
                              output_limit=output_limit,
                              evidence_budget=evidence_budget)
        self.addCleanup(gw.close)
        self.gw_dir = gw_dir
        return gw

    def assert_no_fixture_leftovers(self):
        leaked = scan_fixture_processes('evidence_fixture.py')
        if leaked:
            wait_until('evidence fixtures exit',
                       lambda: not scan_fixture_processes('evidence_fixture.py'),
                       timeout=3.0)
        self.assertEqual(scan_fixture_processes('evidence_fixture.py'), [],
                         f'evidence fixture processes leaked: {leaked}')

    def dump_trace(self):
        print('\n'.join(f'    {line}' for line in self.trace))


class FrameAndIdentityTests(EvidenceCase):
    def test_evidence_limit_frame_validation(self):
        gw = self.make_gw({'true': ['/bin/true']}, evidence_budget=MEB)
        bad_limits = [0, -1, EVIDENCE_LIMIT_MAX + 1, 1.5, True, '1024', None,
                      [1024]]
        for limit in bad_limits:
            frame = json.dumps({'op': 'submit', 'request_id': f'bad-{limit!r}',
                                'name': 'true', 'evidence_limit': limit}).encode() + b'\n'
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(10)
            try:
                sock.connect(gw.address)
                sock.sendall(frame)
                reply = json.loads(sock.recv(65536).split(b'\n', 1)[0])
            finally:
                sock.close()
            self.assertEqual(reply, {'ok': False, 'reason': 'invalid_request'},
                             f'limit={limit!r} -> {reply}')
        # An unknown extra key alongside evidence_limit is still invalid.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        try:
            sock.connect(gw.address)
            sock.sendall(json.dumps({'op': 'submit', 'request_id': 'extra',
                                     'name': 'true', 'evidence_limit': 1,
                                     'x': 1}).encode() + b'\n')
            reply = json.loads(sock.recv(65536).split(b'\n', 1)[0])
        finally:
            sock.close()
        self.assertEqual(reply, {'ok': False, 'reason': 'invalid_request'})
        self.assertEqual(gw._records, {})
        # Boundary values are accepted; /bin/true speaks no evidence framing,
        # so the settled verdict is invalid_evidence (missing header).
        for index, limit in enumerate((1, EVIDENCE_LIMIT_MAX)):
            rid = f'bound-{index}'
            reply = gw_call(gw.address, {'op': 'submit', 'request_id': rid,
                                         'name': 'true', 'evidence_limit': limit})
            self.assertTrue(reply['ok'], reply)
            status = wait_status(gw.address, rid)
            self.assertEqual(status['state'], 'finished')
            with self.assertRaises(EvidenceError) as caught:
                gw.open_evidence(rid)
            self.assertEqual(caught.exception.reason, 'invalid_evidence')
        self.assertEqual(gw._ev_reserved, 0)

    def test_evidence_limit_part_of_request_identity(self):
        log = self.path('id.starts.log')
        pidf = self.path('id.pid')
        ev_cmd = evidence_argv('ID', pidf, log, 0, 'id-empty\n', 0, 'empty', 0)
        plain_cmd = GF + ['health', 'id-plain-ok']
        gw = self.make_gw({'ev': ev_cmd, 'plain': plain_cmd},
                           max_running=2, evidence_budget=MEB)

        # Legacy request (no evidence_limit) and an evidence request with the
        # same id are different identities -> id_conflict.
        legacy = gw_call(gw.address, {'op': 'submit', 'request_id': 'same',
                                      'name': 'plain'})
        self.assertTrue(legacy['ok'], legacy)
        legacy_status = wait_status(gw.address, 'same')
        self.assertEqual(legacy_status['exit_code'], 0)
        conflict = gw_call(gw.address, {'op': 'submit', 'request_id': 'same',
                                       'name': 'plain', 'evidence_limit': 1024})
        self.assertEqual(conflict, {'ok': False, 'reason': 'id_conflict'})
        # Same id+name+limit replays the original receipt and starts once.
        ev1 = gw_call(gw.address, {'op': 'submit', 'request_id': 'evsame',
                                  'name': 'ev', 'evidence_limit': 1024})
        self.assertTrue(ev1['ok'], ev1)
        wait_status(gw.address, 'evsame')
        ev1_retry = gw_call(gw.address, {'op': 'submit', 'request_id': 'evsame',
                                         'name': 'ev', 'evidence_limit': 1024})
        self.assertEqual(ev1_retry, ev1)
        different_limit = gw_call(gw.address, {'op': 'submit', 'request_id': 'evsame',
                                               'name': 'ev', 'evidence_limit': 2048})
        self.assertEqual(different_limit, {'ok': False, 'reason': 'id_conflict'})
        different_name = gw_call(gw.address, {'op': 'submit', 'request_id': 'evsame',
                                              'name': 'plain', 'evidence_limit': 1024})
        self.assertEqual(different_name, {'ok': False, 'reason': 'id_conflict'})
        self.assertEqual(count_started(log, 'ID'), 1)
        self.note('identity: omitted vs value differ; (id,name,limit) resend '
                  'replays; changed limit/name -> id_conflict; evidence starts=1')
        self.dump_trace()


class AcceptanceScenarioTests(EvidenceCase):
    """The exact end-to-end acceptance flow from the task statement."""

    def test_quota_archive_confirm_reader_lifecycle_and_b_retry(self):
        a_pid = self.path('A.pid')
        b_pid = self.path('B.pid')
        starts = self.path('starts.log')
        tail_a = 'EVID-A-TAIL-7-MARKER\n'
        body_a = evidence_fixture._pattern(MEB)

        commands = {
            'evA': evidence_argv('A', a_pid, starts, 60000, tail_a, 7,
                                 'exact', MEB),
            'evB': evidence_argv('B', b_pid, starts, 0, 'B-done-MARKER\n', 0,
                                 'exact', 64),
            'legacy': GF + ['health', 'legacy-no-evidence-OK'],
        }
        gw = self.make_gw(commands, max_running=2, output_limit=4096,
                          evidence_budget=MEB)
        address = gw.address

        # ---- A: real PTY output past the tail cap + full budget evidence ----
        submit_a = gw_call(address, {'op': 'submit', 'request_id': 'acc-A',
                                     'name': 'evA', 'evidence_limit': MEB})
        self.assertTrue(submit_a['ok'], submit_a)
        a_diag_pid = wait_until('A fixture pid file',
                                lambda: int(read_text(a_pid).strip() or 0) or None)
        self.assertEqual(count_started(starts, 'A'), 1)
        status_a = wait_status(address, 'acc-A', timeout=40)
        self.assertEqual(status_a['state'], 'finished')
        self.assertEqual(status_a['exit_code'], 7, status_a)
        terminal_a = base64.b64decode(status_a['output_b64'])
        self.assertEqual(len(terminal_a), 4096)
        self.assertTrue(terminal_a.endswith(tail_a.encode()), terminal_a[-40:])
        expected_total = 60000 + len(tail_a.encode())
        self.assertEqual(status_a['dropped_bytes'], expected_total - 4096)
        wait_until('A running slot released',
                   lambda: gw._slots._active_count == 0)
        self.assertEqual(gw._ev_reserved, 0)
        self.assertEqual(gw._ev_used, MEB)
        self.note(f'A finished pid={a_diag_pid} exit=7 terminal='
                  f'{len(terminal_a)}B tail={terminal_a[-len(tail_a):]!r} '
                  f'dropped={status_a["dropped_bytes"]}B; evidence quota '
                  f'used={gw._ev_used} reserved={gw._ev_reserved}')

        # ---- Read a little, close without confirming: quota stays held ----
        r0 = gw.open_evidence('acc-A')
        self.assertEqual(r0.size, MEB)
        head0 = r0.read(4096)
        self.assertEqual(len(head0), 4096)
        self.assertEqual(head0, body_a[:4096])
        r0.close()
        self.assertEqual(gw._ev_used, MEB)
        self.note('first archive reader read 4096B and closed without '
                  'confirm; quota still held at used=%d' % gw._ev_used)

        # ---- B requests the whole budget while A is unconfirmed: refused ----
        b_reject = gw_call(address, {'op': 'submit', 'request_id': 'acc-B',
                                     'name': 'evB', 'evidence_limit': MEB})
        self.assertEqual(b_reject, {'ok': False, 'reason': 'evidence_capacity'},
                         b_reject)
        self.assertNotIn('acc-B', gw._records)
        self.assertNotIn('acc-B', gw._pending)
        self.assertFalse(os.path.exists(b_pid))
        self.assertEqual(count_started(starts, 'B'), 0)
        self.assertEqual(count_started(starts, 'A'), 1)
        self.note('partial reader closed unconfirmed -> B full-budget submit '
                  f'rejected evidence_capacity; B process never started; '
                  f'A starts={count_started(starts, "A")} B starts=0')

        # ---- A legacy-style diagnostic without evidence still runs ----
        legacy = gw_call(address, {'op': 'submit', 'request_id': 'acc-legacy',
                                   'name': 'legacy'})
        self.assertTrue(legacy['ok'], legacy)
        legacy_status = wait_status(address, 'acc-legacy')
        self.assertEqual(legacy_status['exit_code'], 0)
        self.assertEqual(base64.b64decode(legacy_status['output_b64']),
                         b'legacy-no-evidence-OK\n')
        wait_until('legacy slot released',
                   lambda: gw._slots._active_count == 0)
        self.assertEqual(gw._ev_used, MEB)
        self.note('legacy no-evidence diagnostic ran and returned '
                  'b\'legacy-no-evidence-OK\\n\' while A evidence occupies budget')

        # ---- Reopen A, read every binary byte, verify length and sha ----
        r1 = gw.open_evidence('acc-A')
        self.assertEqual(r1.size, MEB)
        sha_a = hashlib.sha256(body_a).hexdigest()
        self.assertEqual(r1.sha256, sha_a)
        assembled = b''
        read_lengths = []
        while True:
            chunk = r1.read(32768)
            if not chunk:
                break
            read_lengths.append(len(chunk))
            assembled += chunk
        self.assertEqual(len(assembled), MEB)
        self.assertEqual(assembled, body_a)
        self.assertEqual(hashlib.sha256(assembled).hexdigest(), r1.sha256)
        receipt = r1.receipt()
        self.assertTrue(1 <= len(receipt) <= 128)
        self.note(f'A reopened: {len(read_lengths)} reads lengths='
                  f'{read_lengths[:3]}...{read_lengths[-1:]} total={len(assembled)}B '
                  f'sha256={r1.sha256[:16]}... receipt_len={len(receipt)}')

        # ---- A second reader has only read the opening; confirm happens ----
        r2 = gw.open_evidence('acc-A')
        opening = r2.read(4096)
        self.assertEqual(opening, body_a[:4096])
        # r2 has not read the whole body yet -> its receipt is unavailable.
        with self.assertRaises(EvidenceError) as caught:
            r2.receipt()
        self.assertEqual(caught.exception.reason, 'incomplete')

        self.assertTrue(gw.confirm_evidence('acc-A', receipt))
        self.assertFalse(gw.confirm_evidence('acc-A', receipt))  # same cred
        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('acc-A')
        self.assertEqual(caught.exception.reason, 'archived')
        with self.assertRaises(EvidenceError) as caught:
            gw.confirm_evidence('acc-A', '0' * 64)
        self.assertEqual(caught.exception.reason, 'invalid_receipt')
        self.note('confirm(A, receipt)=True; duplicate same receipt=False; '
                  'new open -> archived; wrong receipt -> invalid_receipt')

        # The already-open r2 still reads the remainder of the frozen body.
        rest = opening
        while True:
            chunk = r2.read(32768)
            if not chunk:
                break
            rest += chunk
        self.assertEqual(rest, body_a)
        self.assertEqual(hashlib.sha256(rest).hexdigest(), sha_a)
        self.assertEqual(gw._ev_used, MEB)  # handles still open -> space held

        # B still refused while either reader handle is open.
        for label in ('r2-open',):
            b_reject2 = gw_call(address, {'op': 'submit', 'request_id': 'acc-B',
                                         'name': 'evB', 'evidence_limit': MEB})
            self.assertEqual(b_reject2, {'ok': False,
                                        'reason': 'evidence_capacity'},
                             f'B while {label}: {b_reject2}')
        self.assertEqual(count_started(starts, 'B'), 0)

        r2.close()
        # r1 (the full reader that minted the receipt) is still open too.
        b_reject3 = gw_call(address, {'op': 'submit', 'request_id': 'acc-B',
                                      'name': 'evB', 'evidence_limit': MEB})
        self.assertEqual(b_reject3, {'ok': False, 'reason': 'evidence_capacity'},
                         b_reject3)
        r1.close()
        # Confirm + last handle closed -> the body charge is released.
        wait_until('A evidence quota released after last reader close',
                   lambda: gw._ev_used == 0 and gw._ev_reserved == 0)
        self.note('r2 drained remainder and closed; r1 still open kept B '
                  'refused; closing r1 released A quota '
                  f'used={gw._ev_used}')

        # ---- Retry B with the SAME id and parameters: now admitted ----
        b_ok = gw_call(address, {'op': 'submit', 'request_id': 'acc-B',
                                 'name': 'evB', 'evidence_limit': MEB})
        self.assertTrue(b_ok['ok'], b_ok)
        status_b = wait_status(address, 'acc-B', timeout=30)
        self.assertEqual(status_b['exit_code'], 0)
        self.assertTrue(base64.b64decode(status_b['output_b64']).endswith(
            b'B-done-MARKER\n'))
        wait_until('B slot released',
                   lambda: gw._slots._active_count == 0)
        self.assertEqual(count_started(starts, 'A'), 1)
        self.assertEqual(count_started(starts, 'B'), 1)
        self.assertEqual(count_started(starts), 2)
        rb = gw.open_evidence('acc-B')
        self.assertEqual(rb.size, 64)
        self.assertEqual(rb.sha256,
                         hashlib.sha256(evidence_fixture._pattern(64)).hexdigest())
        body_b = b''
        while True:
            chunk = rb.read(4096)
            if not chunk:
                break
            body_b += chunk
        self.assertEqual(body_b, evidence_fixture._pattern(64))
        rb.close()
        self.note(f'B retried under same id after release: pid={b_ok["pid"]} '
                  f'exit={status_b["exit_code"]} evidence={rb.size}B '
                  f'sha={rb.sha256[:16]}...; start records A=1 B=1 total=2')

        gw.close()
        self.assertFalse(os.path.exists(gw.address))
        self.assertFalse(os.path.exists(gw._evidence_spool_dir))
        self.assert_no_fixture_leftovers()
        self.dump_trace()


class VerdictAndReaderTests(EvidenceCase):
    def _three_verdict_gateway(self):
        log = self.path('verdicts.log')
        l = 4096
        commands = {
            'ok': evidence_argv('OK', self.path('ok.pid'), log, 1000,
                                 'TAIL-OK-42-MARKER\n', 42, 'exact', l),
            'over': evidence_argv('OVER', self.path('over.pid'), log, 1000,
                                   'TAIL-OVER-43-MARKER\n', 43, 'over', l),
            'decl': evidence_argv('DECL', self.path('decl.pid'), log, 1000,
                                   'TAIL-DECL-44-MARKER\n', 44, 'decl-short',
                                   100, declared=l),
            'legacy': GF + ['health', 'plain-terminal-ok'],
        }
        gw = self.make_gw(commands, max_running=3, output_limit=256,
                          evidence_budget=MEB)
        return gw, log, l

    def test_exact_over_and_declared_mismatch_verdicts(self):
        gw, log, l = self._three_verdict_gateway()
        address = gw.address
        for rid, name, limit in (('v-ok', 'ok', l), ('v-over', 'over', l),
                                 ('v-decl', 'decl', l)):
            reply = gw_call(address, {'op': 'submit', 'request_id': rid,
                                      'name': name, 'evidence_limit': limit})
            self.assertTrue(reply['ok'], (rid, reply))
        results = {rid: wait_status(address, rid)
                   for rid in ('v-ok', 'v-over', 'v-decl')}

        # Real exit codes and exact PTY tails are preserved per diagnostic.
        expected = {
            'v-ok': (42, b'TAIL-OK-42-MARKER\n', 1000),
            'v-over': (43, b'TAIL-OVER-43-MARKER\n', 1000),
            'v-decl': (44, b'TAIL-DECL-44-MARKER\n', 1000),
        }
        for rid, (code, tail, burst) in expected.items():
            st = results[rid]
            self.assertEqual(st['exit_code'], code, rid)
            terminal = base64.b64decode(st['output_b64'])
            self.assertEqual(len(terminal), 256)
            self.assertTrue(terminal.endswith(tail), (rid, terminal[-40:]))
            self.assertEqual(st['dropped_bytes'], burst + len(tail) - 256, rid)
            self.note(f'{rid}: exit={code} tail={tail!r} retained=256B '
                      f'dropped={st["dropped_bytes"]}')

        # Quota settled: only the exact body charges 4096; failures refund.
        wait_until('all verdict slots released',
                   lambda: gw._slots._active_count == 0)
        self.assertEqual(gw._ev_reserved, 0)
        self.assertEqual(gw._ev_used, l)

        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('v-over')
        self.assertEqual(caught.exception.reason, 'overflow')
        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('v-decl')
        self.assertEqual(caught.exception.reason, 'invalid_evidence')
        # No half evidence is reachable and no receipt can be forged.
        for rid in ('v-over', 'v-decl'):
            with self.assertRaises(EvidenceError) as caught:
                gw.confirm_evidence(rid, 'x' * 64)
            self.assertEqual(caught.exception.reason, 'invalid_receipt')
        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('ghost')
        self.assertEqual(caught.exception.reason, 'unknown_request')

        legacy = gw_call(address, {'op': 'submit', 'request_id': 'v-legacy',
                                   'name': 'legacy'})
        self.assertTrue(legacy['ok'], legacy)
        wait_status(address, 'v-legacy')
        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('v-legacy')
        self.assertEqual(caught.exception.reason, 'not_requested')
        self.note('verdicts: over->overflow, decl-mismatch->invalid_evidence; '
                  'both unreadable and fully refunded; legacy->not_requested')

        # ---- Reader validation, incomplete receipt, wrong credential ----
        reader = gw.open_evidence('v-ok')
        self.assertEqual(reader.size, l)
        self.assertEqual(reader.sha256,
                         hashlib.sha256(evidence_fixture._pattern(l)).hexdigest())
        for bad in (0, 65537, -1, 1.5, 'x', True):
            with self.assertRaises(ValueError):
                reader.read(bad)
        partial = reader.read(100)
        self.assertEqual(len(partial), 100)
        with self.assertRaises(EvidenceError) as caught:
            reader.receipt()
        self.assertEqual(caught.exception.reason, 'incomplete')
        for bad_receipt in ('', 'x', '0' * 64, 123, None):
            with self.assertRaises(EvidenceError) as caught:
                gw.confirm_evidence('v-ok', bad_receipt)
            self.assertEqual(caught.exception.reason, 'invalid_receipt',
                             bad_receipt)
        # Confirmation never happened, so the body charge stays held.
        self.assertEqual(gw._ev_used, l)
        reader.close()
        self.assertEqual(gw._ev_used, l)
        self.note('partial read (100/4096) -> receipt incomplete; bad '
                  'credentials -> invalid_receipt; closing unconfirmed '
                  'handle does not release quota')

        # ---- Full read mintss a receipt; per-request handle cap of 8 ----
        full = gw.open_evidence('v-ok')
        chunks = []
        while True:
            chunk = full.read(32768)
            if not chunk:
                break
            chunks.append(chunk)
        body = b''.join(chunks)
        self.assertEqual(body, evidence_fixture._pattern(l))
        receipt = full.receipt()
        self.assertEqual(len(receipt), 64)

        extras = [gw.open_evidence('v-ok') for _ in range(EVIDENCE_MAX_READERS - 1)]
        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('v-ok')
        self.assertEqual(caught.exception.reason, 'reader_capacity')
        extras[0].close()
        replacement = gw.open_evidence('v-ok')  # frees one slot
        self.assertIsNotNone(replacement)
        self.note(f'handle cap={EVIDENCE_MAX_READERS}: 8 concurrent opens OK, '
                  '9th -> reader_capacity; closing one allows another open')

        # Cross-request receipt rejection is covered in a dedicated test.
        for handle in extras:
            handle.close()
        replacement.close()
        full.close()
        self.assertEqual(gw._ev_used, l)  # not confirmed yet

        self.assertTrue(gw.confirm_evidence('v-ok', receipt))
        self.assertEqual(gw.confirm_evidence('v-ok', receipt), False)
        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('v-ok')
        self.assertEqual(caught.exception.reason, 'archived')
        # Every handle was closed before confirm, so confirmation releases
        # the charge immediately.
        wait_until('confirmed evidence released with no handles',
                   lambda: gw._ev_used == 0)
        self.note('full read receipt confirmed; duplicate=False; open->'
                  'archived; with every handle closed quota released')
        self.assert_no_fixture_leftovers()
        self.dump_trace()

    def test_cross_request_receipt_is_rejected(self):
        log = self.path('cross.log')
        cmd_a = evidence_argv('CA', self.path('ca.pid'), log, 0, 'CA\n', 0,
                              'exact', 128)
        cmd_b = evidence_argv('CB', self.path('cb.pid'), log, 0, 'CB\n', 0,
                              'empty', 0)
        gw = self.make_gw({'ca': cmd_a, 'cb': cmd_b}, max_running=2,
                          evidence_budget=MEB)
        ca = gw_call(gw.address, {'op': 'submit', 'request_id': 'cross-a',
                                  'name': 'ca', 'evidence_limit': 4096})
        cb = gw_call(gw.address, {'op': 'submit', 'request_id': 'cross-b',
                                  'name': 'cb', 'evidence_limit': 4096})
        self.assertTrue(ca['ok'] and cb['ok'], (ca, cb))
        wait_status(gw.address, 'cross-a')
        wait_status(gw.address, 'cross-b')
        ra = gw.open_evidence('cross-a')
        while ra.read(4096):
            pass
        receipt_a = ra.receipt()
        rb = gw.open_evidence('cross-b')
        self.assertEqual(rb.size, 0)
        self.assertEqual(rb.read(10), b'')
        receipt_b = rb.receipt()
        self.assertNotEqual(receipt_a, receipt_b)
        with self.assertRaises(EvidenceError) as caught:
            gw.confirm_evidence('cross-b', receipt_a)
        self.assertEqual(caught.exception.reason, 'invalid_receipt')
        with self.assertRaises(EvidenceError) as caught:
            gw.confirm_evidence('cross-a', receipt_b)
        self.assertEqual(caught.exception.reason, 'invalid_receipt')
        self.assertTrue(gw.confirm_evidence('cross-a', receipt_a))
        self.assertTrue(gw.confirm_evidence('cross-b', receipt_b))
        ra.close()
        rb.close()
        wait_until('cross quota released', lambda: gw._ev_used == 0)
        self.assert_no_fixture_leftovers()

    def test_pending_then_settles_and_closed_semantics(self):
        # A diagnostic that writes the header and then holds the evidence FD.
        hold_code = (
            "import os,time;"
            "fd=int(os.environ['DIAGNOSTIC_EVIDENCE_FD']);"
            "os.write(fd,b'\\x00'*8);"
            "open(%r,'w').write(str(os.getpid()));"
            "time.sleep(30)" % self.path('hold.pid'))
        gw = self.make_gw({'hold': [PY, '-B', '-c', hold_code]},
                          max_running=1, evidence_budget=MEB)
        reply = gw_call(gw.address, {'op': 'submit', 'request_id': 'hold-1',
                                     'name': 'hold', 'evidence_limit': 4096})
        self.assertTrue(reply['ok'], reply)
        wait_until('hold diagnostic pid',
                   lambda: int(read_text(self.path('hold.pid')).strip() or 0) or None)
        with self.assertRaises(EvidenceError) as caught:
            gw.open_evidence('hold-1')
        self.assertEqual(caught.exception.reason, 'pending')
        # Unknown id confirmation before anything.
        with self.assertRaises(EvidenceError) as caught:
            gw.confirm_evidence('ghost', 'abc')
        self.assertEqual(caught.exception.reason, 'unknown_request')

        # A finished empty evidence item for the closed-semantics checks.
        log = self.path('closed.log')
        cmd = evidence_argv('CLOSE', self.path('close.pid'), log, 0,
                            'CLOSE-TAIL\n', 0, 'empty', 0)
        gw2 = self.make_gw({'ev': cmd}, max_running=1, evidence_budget=MEB,
                            dirname='gw2')
        rid = 'close-1'
        self.assertTrue(gw_call(gw2.address, {'op': 'submit', 'request_id': rid,
                                             'name': 'ev',
                                             'evidence_limit': 4096})['ok'])
        wait_status(gw2.address, rid)
        reader = gw2.open_evidence(rid)
        self.assertEqual(reader.read(), b'')
        receipt = reader.receipt()
        gw2.close()
        with self.assertRaises(EvidenceError) as caught:
            gw2.open_evidence(rid)
        self.assertEqual(caught.exception.reason, 'closed')
        with self.assertRaises(EvidenceError) as caught:
            gw2.confirm_evidence(rid, receipt)
        self.assertEqual(caught.exception.reason, 'closed')
        with self.assertRaises(EvidenceError) as caught:
            reader.read()
        self.assertEqual(caught.exception.reason, 'closed')
        with self.assertRaises(EvidenceError) as caught:
            reader.receipt()
        self.assertEqual(caught.exception.reason, 'closed')
        reader.close()  # idempotent, must not raise after gateway close
        reader.close()
        gw2.close()  # idempotent
        # The holding gateway is cleaned by addCleanup; cancel it explicitly.
        gw.close()
        self.note('pending while running; after gateway close open/confirm/'
                  'read/receipt all report closed; close() repeatable')
        self.dump_trace()

    def test_replace_keeps_evidence_and_quota(self):
        log = self.path('replace.log')
        cmd = evidence_argv('R', self.path('r.pid'), log, 256,
                             'REPLACE-TAIL\n', 0, 'exact', 2048)
        table = {'ev': cmd}
        gw = self.make_gw(table, max_running=2, output_limit=512,
                          evidence_budget=MEB)
        reply = gw_call(gw.address, {'op': 'submit', 'request_id': 'rep-1',
                                     'name': 'ev', 'evidence_limit': 4096})
        self.assertTrue(reply['ok'], reply)
        wait_status(gw.address, 'rep-1')
        reader = gw.open_evidence('rep-1')
        body = b''
        while True:
            chunk = reader.read(4096)
            if not chunk:
                break
            body += chunk
        receipt = reader.receipt()
        old_generation = gw.active()['generation']

        info = gw.replace(table, probe=[PY, '-B', '-c', 'import sys; sys.exit(0)'],
                          timeout=5)
        self.assertEqual(info['generation'], old_generation + 1)
        # Evidence, bytes, receipt and occupancy survive the control switch.
        self.assertEqual(gw._ev_used, 2048)
        self.assertEqual(reader.size, 2048)
        self.assertEqual(hashlib.sha256(body).hexdigest(), reader.sha256)
        self.assertTrue(gw.confirm_evidence('rep-1', receipt))
        reader.close()
        wait_until('replace evidence released', lambda: gw._ev_used == 0)
        # The socket is served by the new control generation and status works.
        st = gw_call(gw.address, {'op': 'status', 'request_id': 'rep-1'})
        self.assertEqual(st['state'], 'finished')
        self.assertEqual(st['exit_code'], 0)
        self.assert_no_fixture_leftovers()
        self.note(f'replace gen {old_generation}->{info["generation"]} '
                  'preserved evidence body/sha/receipt and quota; status ok')
        self.dump_trace()


class BudgetAndConcurrencyTests(EvidenceCase):
    def test_constructor_budget_validation_and_default_zero(self):
        good = {'a': ['/bin/true']}
        for bad in (-1, EVIDENCE_BUDGET_MAX + 1, True, 1.5, '8MiB', None):
            with self.assertRaises(ValueError):
                DiagnosticGateway(self.path('d'), good, evidence_budget=bad)
        d = Path(self.path('d0'))
        d.mkdir()
        gw = DiagnosticGateway(str(d), good, evidence_budget=0)
        self.addCleanup(gw.close)
        self.assertEqual(gw._evidence_budget, 0)
        rejected = gw_call(gw.address, {'op': 'submit', 'request_id': 'e1',
                                        'name': 'a', 'evidence_limit': 1})
        self.assertEqual(rejected, {'ok': False, 'reason': 'evidence_capacity'})
        legacy = gw_call(gw.address, {'op': 'submit', 'request_id': 'l1',
                                      'name': 'a'})
        self.assertTrue(legacy['ok'], legacy)
        wait_status(gw.address, 'l1')
        self.assertNotIn('e1', gw._records)

        d8 = Path(self.path('d8'))
        d8.mkdir()
        gw8 = DiagnosticGateway(str(d8), good, evidence_budget=EVIDENCE_BUDGET_MAX)
        self.addCleanup(gw8.close)
        self.assertEqual(gw8._evidence_budget, EVIDENCE_BUDGET_MAX)

    def test_concurrent_submits_cannot_over_commit_budget(self):
        log = self.path('concurrent.log')
        cmd = evidence_argv('C', self.path('c.pid'), log, 0, 'empty\n', 0,
                            'empty', 0)
        limit = 4 * KIB
        budget = 4 * limit
        gw = self.make_gw({'ev': cmd}, max_running=8, evidence_budget=budget)
        outcomes = {}
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker(index):
            barrier.wait()
            reply = gw_call(gw.address, {'op': 'submit',
                                         'request_id': f'cc-{index}',
                                         'name': 'ev',
                                         'evidence_limit': limit}, timeout=30)
            with lock:
                outcomes[index] = reply

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(40)
        ok = sorted(i for i, r in outcomes.items() if r.get('ok'))
        cap = sorted(i for i, r in outcomes.items()
                     if r == {'ok': False, 'reason': 'evidence_capacity'})
        self.assertEqual(len(ok), 4, outcomes)
        self.assertEqual(len(cap), 4, outcomes)
        self.assertEqual(gw._ev_reserved, 4 * limit)  # not settled yet
        for index in ok:
            status = wait_status(gw.address, f'cc-{index}', timeout=30)
            self.assertEqual(status['exit_code'], 0)
        wait_until('concurrent evidence settled',
                   lambda: gw._ev_reserved == 0)
        # Empty bodies charge zero actual bytes after settlement.
        self.assertEqual(gw._ev_used, 0)
        self.assertEqual(count_started(log, 'C'), 4)
        self.note(f'8 concurrent full-limit submits against budget '
                  f'{budget}B: admitted={ok} capacity={cap}; reservations '
                  'never exceeded budget; exactly 4 fixtures started')
        self.assert_no_fixture_leftovers()
        self.dump_trace()

    def test_concurrent_same_id_evidence_reserves_once_and_starts_once(self):
        log = self.path('sameid.log')
        pidf = self.path('sameid.pid')
        cmd = evidence_argv('SAME', pidf, log, 0, 'same-empty\n', 0,
                           'empty', 0)
        gw = self.make_gw({'ev': cmd}, max_running=2, evidence_budget=MEB)
        outcomes = []
        lock = threading.Lock()
        barrier = threading.Barrier(6)

        def worker():
            barrier.wait()
            reply = gw_call(gw.address, {'op': 'submit',
                                         'request_id': 'same-ev-id',
                                         'name': 'ev',
                                         'evidence_limit': 4096}, timeout=30)
            with lock:
                outcomes.append(reply)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(40)
        self.assertEqual(len(outcomes), 6)
        self.assertTrue(all(r.get('ok') for r in outcomes), outcomes)
        pids = {r['pid'] for r in outcomes}
        self.assertEqual(len(pids), 1, outcomes)
        wait_status(gw.address, 'same-ev-id')
        self.assertEqual(count_started(log, 'SAME'), 1)
        self.assertEqual(gw._ev_reserved, 0)
        self.note(f'6 concurrent identical (id,name,limit) submits all got '
                  f'the same pid={next(iter(pids))}; fixture starts=1; '
                  'reservation counted once')
        self.assert_no_fixture_leftovers()
        self.dump_trace()


if __name__ == '__main__':
    unittest.main(verbosity=2)
