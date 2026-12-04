"""Trusted local fixtures for JobControlTerminal acceptance tests.

Every mode performs the b'R'/b'G' readiness handshake over
``DIAGNOSTIC_READY_FD`` unless noted, so it is safe to launch while the
console belongs to another job. Side-channel facts (PIDs, exit markers) are
written to argv-named files or printed to the PTY so the captured stream is
deterministic.

Modes:
  setup    report pid/pgid/foreground/termios, then read one byte at a time.
           ``setup`` arguments: [mode]
  echo     same readiness handshake, then report the initial foreground and
           terminal mode, read one line, report it, read a second line.
  exit     ``exit code``: become ready, then exit with `code` (no terminal).
  silent   never touch the ready fd; exit immediately with a code.
  wrong    write b'X' instead of b'R'.
  slow     sleep before writing b'R' (drives ready_timeout).
  sleep    become ready, then sleep until killed (drives close/cancel).
"""
import os
import sys
import termios
import time


def ready(fd):
    os.write(fd, b'R')
    assert os.read(fd, 1) == b'G'
    os.close(fd)


def report(tty, label):
    attrs = termios.tcgetattr(tty)
    flags = attrs[3]
    print(
        f'{label} pid={os.getpid()} pgid={os.getpgrp()} '
        f'fg={os.tcgetpgrp(tty)} '
        f'echo={int(bool(flags & termios.ECHO))} '
        f'canon={int(bool(flags & termios.ICANON))} '
        f'isig={int(bool(flags & termios.ISIG))} '
        f'vintr={attrs[6][termios.VINTR].hex()} '
        f'vsusp={attrs[6][termios.VSUSP].hex()}',
        flush=True,
    )


def main():
    mode = sys.argv[1]
    fd = int(os.environ['DIAGNOSTIC_READY_FD'])
    if mode == 'silent':
        return int(sys.argv[2])
    if mode == 'wrong':
        os.write(fd, b'X')
        os.read(fd, 1)
        return int(sys.argv[2])
    if mode == 'slow':
        time.sleep(float(sys.argv[2]))
        ready(fd)
        time.sleep(30)
        return 0
    if mode == 'exit':
        ready(fd)
        return int(sys.argv[2])

    ready(fd)
    tty = os.open('/dev/tty', os.O_RDWR)
    if mode == 'sleep':
        report(tty, 'S')
        time.sleep(30)
        return 0
    if mode == 'setup':
        # A stops echo/canonical input and rebinds VINTR, keeping ISIG and VSUSP.
        attrs = termios.tcgetattr(tty)
        attrs[3] &= ~(termios.ECHO | termios.ICANON)
        attrs[6][termios.VINTR] = b'\x1d'
        termios.tcsetattr(tty, termios.TCSANOW, attrs)
        report(tty, 'A')
        while True:
            byte = os.read(tty, 1)
            if byte:
                print(f'A read={byte.hex()}', flush=True)
    if mode == 'echo':
        report(tty, 'B')
        line = sys.stdin.readline()
        print(f'B line={line!r}', flush=True)
        sys.stdin.readline()  # second line: Ctrl-C ends us instead
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
