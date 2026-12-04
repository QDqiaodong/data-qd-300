"""Minimal end-to-end example for DiagnosticGateway evidence snapshots.

Run with: python3 -B demo_evidence.py

It shows, over the real Unix socket + the in-process gateway API:
  * submitting an evidence diagnostic with ``evidence_limit``,
  * reading the real exit code and exact PTY tail from status,
  * opening an independent read handle, streaming the binary body and
    checking its length/SHA-256,
  * what to do when a read is interrupted halfway (close the handle and
    reopen from byte zero; nothing is released until confirm + last close),
  * quota admission before/after archiving, including an ``evidence_capacity``
    rejection that starts no process,
  * the overflow / invalid_evidence verdicts with the real exit codes/tails.
"""
import base64
import hashlib
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path

from terminal_gateway import DiagnosticGateway, EvidenceError

PROJECT = Path(__file__).resolve().parent
PY = sys.executable
EF = [PY, '-B', str(PROJECT / 'evidence_fixture.py')]
GF = [PY, '-B', str(PROJECT / 'gateway_fixture.py')]


def call(address, payload, timeout=30):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(address)
        sock.sendall(json.dumps(payload, separators=(',', ':')).encode() + b'\n')
        buf = b''
        while b'\n' not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf.split(b'\n', 1)[0].decode())
    finally:
        sock.close()


def wait_finished(address, request_id):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        status = call(address, {'op': 'status', 'request_id': request_id})
        if status.get('state') == 'finished':
            return status
        time.sleep(0.02)
    raise RuntimeError(f'{request_id} did not finish: {status!r}')


def read_all(reader, block=32768):
    parts = []
    lengths = []
    while True:
        chunk = reader.read(block)
        if not chunk:
            break
        lengths.append(len(chunk))
        parts.append(chunk)
    return b''.join(parts), lengths


def ev_argv(tag, log, tail, code, mode, size, burst=0, declared=None,
            pid_file=None):
    pid_file = pid_file or os.path.join(os.path.dirname(log), f'{tag}.pid')
    argv = EF + ['evidence-pump', tag, pid_file, log, str(burst), tail,
                 str(code), mode, str(size)]
    if declared is not None:
        argv.append(str(declared))
    return argv


def main():
    directory = tempfile.mkdtemp(prefix='gateway-evidence-demo-')
    log = os.path.join(directory, 'starts.log')
    budget = 8 * 1024
    limit_a = 4 * 1024

    commands = {
        # A writes exactly its 4 KiB reserved body and a PTY tail past cap.
        'snapshot-a': ev_argv('A', log, 'DEMO-A-TAIL-7\n', 7, 'exact',
                              limit_a, burst=2000),
        # B asks for the whole 8 KiB budget; its real body is tiny.
        'snapshot-b': ev_argv('B', log, 'DEMO-B-TAIL-0\n', 0, 'exact', 16),
        'legacy': GF + ['health', 'demo-legacy-ok'],
        'ok4k': ev_argv('OK', log, 'DEMO-OK-42\n', 42, 'exact', 4096,
                        burst=500),
        'over4k': ev_argv('OVER', log, 'DEMO-OVER-43\n', 43, 'over', 4096,
                          burst=500),
        'declbad': ev_argv('DECL', log, 'DEMO-DECL-44\n', 44,
                            'decl-short', 64, burst=500, declared=4096),
    }

    with DiagnosticGateway(directory, commands, max_running=3,
                           output_limit=256,
                           evidence_budget=budget) as gw:
        address = gw.address
        print(f'gateway: {directory}  evidence_budget={budget}B')

        # ---- Submit A over the real socket with an evidence reservation ----
        receipt = call(address, {'op': 'submit', 'request_id': 'demo-A',
                                 'name': 'snapshot-a',
                                 'evidence_limit': limit_a})
        print(f'submit A: {receipt}  evidence_limit={limit_a}B')
        status_a = wait_finished(address, 'demo-A')
        tail_a = base64.b64decode(status_a['output_b64'])[-len(
            b'DEMO-A-TAIL-7\n'):]
        print(f'A status: exit_code={status_a["exit_code"]} '
              f'dropped={status_a["dropped_bytes"]} tail={tail_a!r} '
              f'quota_used={gw._ev_used}B reserved={gw._ev_reserved}B')

        # ---- Interrupted half-read: close the handle, reopen from zero ----
        partial = gw.open_evidence('demo-A')
        first = partial.read(1024)
        print(f'partial reader: first read={len(first)}B; simulating an '
              f'interrupted archive read -> close handle')
        partial.close()
        print(f'  after partial close (unconfirmed): quota_used='
              f'{gw._ev_used}B (evidence retained)')

        # ---- B applies for the whole budget while A is unconfirmed ----
        b_refused = call(address, {'op': 'submit', 'request_id': 'demo-B',
                                   'name': 'snapshot-b',
                                   'evidence_limit': budget})
        print(f'submit B before archive A: {b_refused} '
              f'(B start records={open(log).read().count("tag=B ") if os.path.exists(log) else 0})')
        legacy = call(address, {'op': 'submit', 'request_id': 'demo-legacy',
                               'name': 'legacy'})
        legacy_status = wait_finished(address, 'demo-legacy')
        print(f'legacy no-evidence submit: ok; exit={legacy_status["exit_code"]} '
              f'output={base64.b64decode(legacy_status["output_b64"])!r}')

        # ---- Reopen A, stream the whole body, verify length and sha ----
        reader = gw.open_evidence('demo-A')
        body, lengths = read_all(reader)
        digest = hashlib.sha256(body).hexdigest()
        print(f'A full read: reads={len(lengths)} blocks, '
              f'lengths={lengths[:4]}{"..." if len(lengths) > 4 else ""} '
              f'total={len(body)}B size={reader.size} sha256={digest}')
        credential = reader.receipt()
        print(f'A receipt after complete read: len={len(credential)} '
              f'credential={credential[:16]}...')

        # ---- Confirm archiving; new opens are refused, old handle drains ----
        print(f'confirm A first : {gw.confirm_evidence("demo-A", credential)}')
        print(f'confirm A repeat: {gw.confirm_evidence("demo-A", credential)} '
              f'(same credential -> False)')
        try:
            gw.open_evidence('demo-A')
        except EvidenceError as exc:
            print(f'open A after confirm: EvidenceError({exc.reason})')
        reader.close()
        time.sleep(0.05)
        print(f'after confirm + last handle close: quota_used='
              f'{gw._ev_used}B (space returned to the budget)')

        # ---- Retry B with the same id/parameters: admitted now ----
        b_ok = call(address, {'op': 'submit', 'request_id': 'demo-B',
                              'name': 'snapshot-b',
                              'evidence_limit': budget})
        print(f'submit B retry after release: {b_ok}')
        status_b = wait_finished(address, 'demo-B')
        rb = gw.open_evidence('demo-B')
        body_b, _ = read_all(rb)
        receipt_b = rb.receipt()
        print(f'B status: exit={status_b["exit_code"]} evidence='
              f'{len(body_b)}B sha256={rb.sha256[:16]}... '
              f'(reserved {budget}B settled to actual {len(body_b)}B)')
        print(f'B confirm: {gw.confirm_evidence("demo-B", receipt_b)}; '
              f'closing reader releases its {len(body_b)}B charge')
        rb.close()
        time.sleep(0.05)
        print(f'  quota_used after B archive close={gw._ev_used}B')

        # ---- Exceptional evidence verdicts with real exit codes/tails ----
        print('--- evidence verdict fixtures (limit=4096) ---')
        for rid, name, expected_reason in (
                ('demo-ok', 'ok4k', None),
                ('demo-over', 'over4k', 'overflow'),
                ('demo-decl', 'declbad', 'invalid_evidence')):
            reply = call(address, {'op': 'submit', 'request_id': rid,
                                   'name': name, 'evidence_limit': 4096})
            assert reply.get('ok'), reply
            st = wait_finished(address, rid)
            tail = base64.b64decode(st['output_b64'])[-24:]
            try:
                gw.open_evidence(rid)
                verdict = 'publishable'
            except EvidenceError as exc:
                verdict = exc.reason
            print(f'{rid}: exit_code={st["exit_code"]} tail={tail!r} '
                  f'dropped={st["dropped_bytes"]} evidence={verdict} '
                  f'(expected {expected_reason or "ok"})')
        print(f'final quota: used={gw._ev_used}B reserved={gw._ev_reserved}B')

    print('demo complete; gateway closed and staging removed')


if __name__ == '__main__':
    main()
