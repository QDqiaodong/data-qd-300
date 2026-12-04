"""Fixtures for the DiagnosticGateway acceptance scenarios.

All synchronization uses argv-named files so the PTY stream stays deterministic
and the tests never depend on timing inside the fixture.

Modes:
  probe-park <ready_file> <release_file> <exit_code> [hold_seconds]
      Write the probe pid into <ready_file>, poll until <release_file>
      appears, then exit with <exit_code> (7 for a failed upgrade probe,
      0 for a publishable candidate).  A hold timeout exits with 2 so a
      forgotten release cannot pin a candidate forever.
  legacy-pump <pid_file> <start_log> <burst_bytes> <burst_done_file>
              <exit_trigger> <tail_text> <exit_code>
      Record the real pid and append one start record, write <burst_bytes>
      deterministic raw bytes to the single PTY, mark the burst done, wait
      for <exit_trigger>, write <tail_text> and exit with <exit_code>.
  health <version_text>
      Print <version_text> and exit 0 (the new generation's command argv).
  sleep <seconds>
      Stay alive for <seconds>.
"""
import os
import sys
import time


def _write_pid(path):
    with open(path, 'w') as handle:
        handle.write(str(os.getpid()))


def _wait_file(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.02)
    return False


def probe_park(args):
    ready_file, release_file, exit_code = args[0], args[1], int(args[2])
    hold = float(args[3]) if len(args) > 3 else 120.0
    _write_pid(ready_file)
    if not _wait_file(release_file, hold):
        return 2
    return exit_code


def legacy_pump(args):
    (pid_file, start_log, burst_bytes, burst_done_file,
     exit_trigger, tail_text, exit_code) = args[:7]
    _write_pid(pid_file)
    # One append per real process start; the acceptance proves resends never
    # spawn a second diagnostic.
    with open(start_log, 'a') as handle:
        handle.write(f'started pid={os.getpid()}\n')
    burst = int(burst_bytes)
    if burst:
        pattern = bytes((i * 7 + 3) % 256 for i in range(burst))
        sys.stdout.buffer.write(pattern)
        sys.stdout.buffer.flush()
    with open(burst_done_file, 'w') as handle:
        handle.write(f'{os.getpid()} {burst}\n')
    if not _wait_file(exit_trigger, 120.0):
        return 2
    sys.stdout.buffer.write(tail_text.encode('ascii'))
    sys.stdout.buffer.flush()
    return int(exit_code)


def health(args):
    print(args[0] if args else 'health-ok', flush=True)
    return 0


def sleep_mode(args):
    time.sleep(float(args[0]) if args else 1.0)
    return 0


MODES = {
    'probe-park': probe_park,
    'legacy-pump': legacy_pump,
    'health': health,
    'sleep': sleep_mode,
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in MODES:
        print(f'unknown mode: {sys.argv[1:]!r}', file=sys.stderr)
        return 2
    return MODES[sys.argv[1]](sys.argv[2:])


if __name__ == '__main__':
    raise SystemExit(main())
