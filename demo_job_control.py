"""Minimal JobControlTerminal example: pause a diagnostic, rotate to another,
then resume the first with its original terminal mode.

Run with: python3 -B demo_job_control.py

The two diagnostics are local trusted argv, not a shell. Each performs the
readiness protocol on the descriptor named by DIAGNOSTIC_READY_FD: it writes
b'R' when initialised, waits for b'G', then uses the terminal.
"""
import os
import sys
import time
import termios

from terminal_session import ConsoleError, JobControlTerminal

# A disables echo and canonical input and rebinds VINTR to Ctrl-], keeping
# ISIG and VSUSP (Ctrl-Z). It echoes each byte it reads from /dev/tty.
A = r'''
import os, termios
fd = int(os.environ['DIAGNOSTIC_READY_FD'])
os.write(fd, b'R'); assert os.read(fd, 1) == b'G'; os.close(fd)
tty = os.open('/dev/tty', os.O_RDWR)
attrs = termios.tcgetattr(tty)
attrs[3] &= ~(termios.ECHO | termios.ICANON)
attrs[6][termios.VINTR] = b'\x1d'
termios.tcsetattr(tty, termios.TCSANOW, attrs)
print(f'A fg={os.tcgetpgrp(tty)} vintr={attrs[6][termios.VINTR].hex()}', flush=True)
while True:
    byte = os.read(tty, 1)
    if byte:
        print(f'A read={byte.hex()}', flush=True)
'''

# B only reports the terminal state it inherited, then waits to be ended.
B = r'''
import os, sys, termios
fd = int(os.environ['DIAGNOSTIC_READY_FD'])
os.write(fd, b'R'); assert os.read(fd, 1) == b'G'; os.close(fd)
tty = os.open('/dev/tty', os.O_RDWR)
attrs = termios.tcgetattr(tty)
print(f'B fg={os.tcgetpgrp(tty)} echo={int(bool(attrs[3] & termios.ECHO))} '
      f'vintr={attrs[6][termios.VINTR].hex()}', flush=True)
sys.stdin.readline()
'''


def read_until(term, needle, timeout=3):
    data = b''
    end = time.monotonic() + timeout
    while needle not in data and time.monotonic() < end:
        try:
            data += term.read(timeout=0.1)
        except TimeoutError:
            continue
    assert needle in data, f'expected {needle!r} in {data!r}'
    print(f'  {data.splitlines()[-1].decode(errors="replace")}')


def main():
    with JobControlTerminal(rows=24, columns=80) as term:
        started = term.start('A', [sys.executable, '-B', '-c', A])
        print(f'A started pid={started["pid"]} pgid={started["pgid"]}')
        read_until(term, b'vintr=1d')

        term.write(b'\x1a')                      # real Ctrl-Z pauses A
        stopped = term.wait('A', timeout=2)
        print(f'A stopped: {stopped["state"]} signal={stopped["signal"]}; '
              f'idle fg={os.tcgetpgrp(term._master)} '
              f'vintr={termios.tcgetattr(term._master)[6][termios.VINTR].hex()}')

        # B starts on the same console and sees the initial mode, never A's.
        started_b = term.start('B', [sys.executable, '-B', '-c', B])
        read_until(term, b'echo=1')
        print(f'B started pid={started_b["pid"]}')
        term.write(b'\x03')                      # Ctrl-C ends B
        print(f'B exited exit_code={term.wait("B", timeout=2)["exit_code"]} '
              f'(-SIGINT); A is still {term.wait("A", timeout=0)["state"]}')

        # Resuming A restores its own saved mode, so Ctrl-C is now plain data
        # and only Ctrl-] (its VINTR) ends it with -SIGINT.
        term.resume('A')
        print(f'A resumed pid={started["pid"]} '
              f'fg={os.tcgetpgrp(term._master)} vintr=1d')
        term.write(b'\x03')
        read_until(term, b'A read=03')
        print('A received Ctrl-C as ordinary input 0x03')
        term.write(b'\x1d')
        final = term.wait('A', timeout=2)
        print(f'A exited exit_code={final["exit_code"]} (-SIGINT via Ctrl-]) '
              f'idle fg={os.tcgetpgrp(term._master)}')

        # A failed candidate never disturbs a running console. The readiness
        # protocol reports why a job could not start, then the session is
        # still usable.
        try:
            term.start('bad', ['/nonexistent/diagnostic-tool'])
        except ConsoleError as error:
            print(f'rejected candidate: reason={error.reason} errno={error.errno}')


if __name__ == '__main__':
    main()
