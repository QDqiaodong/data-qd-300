"""Controlled diagnostic worker for DiagnosticBatch acceptance tests.

All side-channel traffic (PIDs, heartbeats) uses argv-named files so the
captured PTY stream stays deterministic.

Modes:
  hold-close  root prints <burst> bytes, spawns a SIGTERM-ignoring helper
              that closes every stdio descriptor, then exits with <code>.
              The helper heartbeats into a file until killed.
  hold-open   same, but the helper keeps the PTY descriptors open.
  tail-write  root exits after spawning a helper; the helper writes
              <tail> to the still-open PTY and then exits naturally.
  spawn-after root exits after spawning a helper; the helper tries to
              spawn another child after the root is gone.
  size        print the initial PTY size and exit.
  echo        echo one argument through the PTY and exit.
  sleep       stay alive for a number of seconds.
  fail        exit immediately with a non-zero code.
  signal      terminate itself with SIGTERM (negative exit code check).
"""
import os
import signal
import sys
import time


def _write_pid(path):
    if path:
        with open(path, 'w') as handle:
            handle.write(str(os.getpid()))


def _heartbeat(path, duration):
    end = time.monotonic() + duration
    while time.monotonic() < end:
        try:
            with open(path, 'w') as handle:
                handle.write(f'{os.getpid()} {time.monotonic():.3f}')
        except OSError:
            pass
        time.sleep(0.05)
    os._exit(0)


def _helper(mode, args):
    # Runs in the forked child; stays in the root's process group/session.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if mode == 'hold-close':
        for fd in (0, 1, 2):
            try:
                os.close(fd)
            except OSError:
                pass
        _heartbeat(args['heartbeat'], args['duration'])
    if mode == 'hold-open':
        _heartbeat(args['heartbeat'], args['duration'])
    if mode == 'tail-write':
        time.sleep(args['delay'])
        os.write(1, args['tail'].encode('ascii'))
        os._exit(0)
    if mode == 'spawn-after':
        time.sleep(0.4)
        grand = os.fork()
        if grand == 0:
            time.sleep(30)
            os._exit(0)
        os.waitpid(grand, 0)
        os._exit(0)
    os._exit(0)


def main():
    mode = sys.argv[1]
    if mode == 'size':
        size = os.get_terminal_size()
        print(f'size={size.lines}x{size.columns}')
        return 0
    if mode == 'echo':
        print(sys.argv[2])
        return 0
    if mode == 'sleep':
        time.sleep(float(sys.argv[2]))
        return 0
    if mode == 'fail':
        return int(sys.argv[2])
    if mode == 'signal':
        signal.raise_signal(signal.SIGTERM)
        return 0

    burst = int(sys.argv[2])
    code = int(sys.argv[3])
    heartbeat = sys.argv[4]
    helper_pid_path = sys.argv[5]
    duration = float(sys.argv[6])
    root_pid_path = sys.argv[7] if len(sys.argv) > 7 else ''

    args = {'heartbeat': heartbeat, 'duration': duration}
    if mode == 'tail-write':
        # argv: tail-write burst code heartbeat helper_pid duration root_pid delay tail
        args['delay'] = float(sys.argv[8])
        args['tail'] = sys.argv[9]

    helper = os.fork()
    if helper == 0:
        _helper(mode, args)
    # Write pid files first, before any PTY output, so observers never block
    # on terminal back-pressure when learning the real pids.
    with open(helper_pid_path, 'w') as handle:
        handle.write(str(helper))
    if root_pid_path:
        _write_pid(root_pid_path)

    if burst:
        pattern = bytes((i * 7 + 3) % 256 for i in range(burst))
        sys.stdout.buffer.write(pattern)
        sys.stdout.buffer.flush()
    print(f'root-done pid={os.getpid()} helper={helper}', flush=True)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
