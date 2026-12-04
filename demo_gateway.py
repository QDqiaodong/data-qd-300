"""Minimal end-to-end example for DiagnosticGateway hot replacement.

Run with: python3 -B demo_gateway.py

Shows:
  * submitting a diagnostic over the Unix socket and reading its result,
  * replacing the control generation with a new command table + probe,
  * retrying the SAME request_id after an uncertain receipt / upgrade: the
    gateway returns the original receipt and never starts the command twice,
  * a new request after the switch using the new table's argv.
"""
import base64
import json
import socket
import sys
import tempfile
import time
from pathlib import Path

from terminal_gateway import DiagnosticGateway

PY = sys.executable


def call(address, payload, timeout=15):
    """One JSON object + newline in, one framed object out."""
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
        return json.loads(buf.split(b'\n', 1)[0].decode('utf-8'))
    finally:
        sock.close()


def submit_retry(address, request_id, name, attempts=5):
    """Submit idempotently: a lost/uncertain receipt is safe to retry because
    the gateway dedupes on (request_id, name) and replays the original
    acceptance receipt."""
    last = None
    for _ in range(attempts):
        try:
            reply = call(address, {'op': 'submit',
                                    'request_id': request_id, 'name': name})
        except (OSError, socket.timeout, ValueError) as exc:
            last = exc
            time.sleep(0.1)
            continue
        if reply.get('ok') or reply.get('reason') == 'id_conflict':
            return reply
        # A definite refusal (unknown_name/busy/capacity/...) is not retryable
        # with the same parameters; return it to the caller.
        return reply
    raise RuntimeError(f'submit {request_id!r} never reached the gateway: {last}')


def wait_result(address, request_id, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = call(address, {'op': 'status', 'request_id': request_id})
        if status.get('state') == 'finished':
            return status
        time.sleep(0.02)
    raise TimeoutError(request_id)


def main():
    directory = tempfile.mkdtemp(prefix='gateway-demo-')
    print(f'gateway directory: {directory}')

    v1 = {'ping': [PY, '-B', '-c', 'print("pong-v1")']}
    with DiagnosticGateway(directory, v1, max_running=2, output_limit=4096) as gw:
        print(f'address: {gw.address}')
        print(f'active before upgrade: {gw.active()}')

        receipt = submit_retry(gw.address, 'ping-1', 'ping')
        print(f'submit ping-1 (v1): {receipt}')
        result = wait_result(gw.address, 'ping-1')
        print(f'ping-1 result: exit={result["exit_code"]} '
              f'output={base64.b64decode(result["output_b64"])!r}')

        # Upgrade: the candidate runs a probe; only a zero exit publishes it.
        probe = [PY, '-B', '-c', 'import sys; print("probe ok"); sys.exit(0)']
        v2 = {'ping': [PY, '-B', '-c', 'print("pong-v2-new-table")']}
        active = gw.replace(v2, probe=probe, timeout=5)
        print(f'active after upgrade: {active}')

        # The receipt was uncertain (or the client simply retries after the
        # switch): the old id+name replays the gen-1 receipt and the original
        # diagnostic is not started again.
        resent = submit_retry(gw.address, 'ping-1', 'ping')
        print(f'retry ping-1 after switch: {resent} '
              f'(same diagnostic pid as before: {resent["pid"] == receipt["pid"]})')

        # A brand-new id is admitted by the new generation's table/argv.
        new_receipt = submit_retry(gw.address, 'ping-2', 'ping')
        print(f'submit ping-2 (v2 table): {new_receipt}')
        new_result = wait_result(gw.address, 'ping-2')
        print(f'ping-2 result: exit={new_result["exit_code"]} '
              f'output={base64.b64decode(new_result["output_b64"])!r}')

        # Unknown ids / names use the documented reasons.
        print('status unknown:', call(gw.address,
                                      {'op': 'status', 'request_id': 'missing'}))
        print('unknown name:', submit_retry(gw.address, 'ping-3', 'removed'))

    print('gateway closed; socket file removed:',
          not Path(gw.address).exists())


if __name__ == '__main__':
    main()
