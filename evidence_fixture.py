"""Fixtures for the DiagnosticGateway evidence snapshot chain.

The evidence protocol (see terminal_gateway.py) is spoken on the writable
descriptor named by ``DIAGNOSTIC_EVIDENCE_FD``: an unsigned big-endian 8-byte
body length followed by the raw body.  Every system write is at most 4096
bytes and short writes are continued.  Standard stdin/stdout/stderr stay on
the gateway's raw PTY, so the terminal tail/exit path is exercised
independently of the evidence stream.

Mode ``evidence-pump`` argv:
    evidence-pump <tag> <pid_file> <start_log> <pty_burst_bytes> <pty_tail>
                  <exit_code> <ev_mode> <ev_size> [ev_declared]
  ev_mode:
    exact       header declares ev_size and ev_size body bytes follow
    over        header declares ev_size+1 and ev_size+1 body bytes follow
                (ev_size is the request's evidence_limit)
    decl-short  header declares ev_declared (default ev_size) but only
                ev_size body bytes are written before exit
    empty       only the 8-byte header declaring length 0
    chunked     exact framing for ev_size bytes written in 1-byte-ish chunks
"""
import os
import struct
import sys
import time


def _write_all(fd, data, chunk=4096):
    """Write ``data`` in chunks of at most ``chunk`` bytes, continuing after
    short writes exactly as the trusted diagnostic contract requires."""
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        part = view[offset:offset + chunk]
        try:
            written = os.write(fd, part)
        except BlockingIOError:
            time.sleep(0.01)
            continue
        if written <= 0:
            raise OSError('evidence write made no progress')
        offset += written


def _pattern(size, salt=0):
    # Deterministic arbitrary binary; includes every byte value across runs.
    return bytes(((i * 7 + 3 + salt) % 256) for i in range(size))


def _write_evidence(fd, declared, body, chunk=4096):
    _write_all(fd, struct.pack('>Q', declared), chunk=8)
    _write_all(fd, body, chunk=chunk)


def evidence_pump(args):
    (tag, pid_file, start_log, pty_burst, pty_tail,
     exit_code, ev_mode, ev_size_s) = args[:8]
    ev_size = int(ev_size_s)

    with open(pid_file, 'w') as handle:
        handle.write(str(os.getpid()))
    with open(start_log, 'a') as handle:
        handle.write(f'started tag={tag} pid={os.getpid()} mode={ev_mode} '
                     f'size={ev_size}\n')

    evidence_fd = int(os.environ['DIAGNOSTIC_EVIDENCE_FD'])

    if ev_mode == 'exact':
        body = _pattern(ev_size)
        _write_evidence(evidence_fd, ev_size, body)
    elif ev_mode == 'over':
        size = ev_size + 1
        body = _pattern(size, salt=1)
        _write_evidence(evidence_fd, size, body)
    elif ev_mode == 'decl-short':
        declared = int(args[8]) if len(args) > 8 else ev_size
        body = _pattern(ev_size, salt=2)
        _write_evidence(evidence_fd, declared, body)
    elif ev_mode == 'empty':
        _write_evidence(evidence_fd, 0, b'')
    elif ev_mode == 'chunked':
        body = _pattern(ev_size, salt=3)
        _write_evidence(evidence_fd, ev_size, body, chunk=1)
    else:
        print(f'unknown evidence mode {ev_mode!r}', file=sys.stderr, flush=True)
        return 2

    # PTY traffic: a deterministic burst (can exceed the retained tail) and a
    # distinctive final marker so the terminal result is independently exact.
    burst = int(pty_burst)
    if burst:
        sys.stdout.buffer.write(_pattern(burst, salt=9))
        sys.stdout.buffer.flush()
    sys.stdout.buffer.write(pty_tail.encode('ascii'))
    sys.stdout.buffer.flush()
    return int(exit_code)


MODES = {
    'evidence-pump': evidence_pump,
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in MODES:
        print(f'unknown mode: {sys.argv[1:]!r}', file=sys.stderr)
        return 2
    return MODES[sys.argv[1]](sys.argv[2:])


if __name__ == '__main__':
    raise SystemExit(main())
