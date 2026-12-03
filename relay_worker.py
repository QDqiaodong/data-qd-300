"""Interactive worker for TerminalRelay tests, driven over side-channel FIFOs.

The worker's stdin/stdout/stderr ride the relay PTY, while the test steers
it through two named pipes whose paths arrive as argv[1] (commands in) and
argv[2] (reports out), so control traffic never pollutes the captured
stream. Emitted output is a deterministic pattern: the byte at emitted
position p is p % 256.
"""
import os
import select
import sys

_PATTERN = bytes(range(256)) * 257  # long enough for any 64 KiB block at any offset


def _read_exact(fd, count):
    chunks = []
    remaining = count
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def main():
    control_path, report_path = sys.argv[1], sys.argv[2]
    assert sys.stdin.isatty() and sys.stdout.isatty()
    size = os.get_terminal_size()
    print(f'ready={size.lines}x{size.columns}', flush=True)
    control = os.open(control_path, os.O_RDONLY)
    report = os.open(report_path, os.O_WRONLY)
    print('ctl-ready', flush=True)
    stdin = sys.stdin.fileno()
    stdout = sys.stdout.fileno()
    read_total = 0
    emit_total = 0

    def say(message):
        os.write(report, message.encode('ascii') + b'\n')

    for line in os.fdopen(control, 'rb'):
        parts = line.split()
        if not parts:
            continue
        verb = parts[0]
        if verb == b'read':
            read_total += len(_read_exact(stdin, int(parts[1])))
            say(f'read {read_total}')
        elif verb == b'expect':
            want = bytes.fromhex(parts[1].decode('ascii'))
            got = _read_exact(stdin, len(want))
            read_total += len(got)
            say('expect ok' if got == want else 'expect bad')
        elif verb == b'emit':
            remaining = int(parts[1])
            while remaining > 0:
                block = _PATTERN[emit_total % 256:emit_total % 256 + min(remaining, 65536)]
                view = memoryview(block)
                while view:
                    view = view[os.write(stdout, view):]
                emit_total += len(block)
                remaining -= len(block)
            say(f'emitted {emit_total}')
        elif verb == b'winsize':
            size = os.get_terminal_size()
            say(f'winsize {size.lines}x{size.columns}')
        elif verb == b'quiescent':
            ready = select.select([stdin], [], [], 0)[0]
            say('quiescent no' if ready else 'quiescent yes')
        elif verb == b'exit':
            print(f'tail={emit_total}', flush=True)
            raise SystemExit(int(parts[1]))
        else:
            raise ValueError(f'unknown command: {line!r}')


if __name__ == '__main__':
    main()
