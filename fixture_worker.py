"""Synthetic interactive worker used by the local demo and tests."""
import os
import sys


assert sys.stdin.isatty() and sys.stdout.isatty()
initial = os.get_terminal_size()
print(f'ready={initial.lines}x{initial.columns}', flush=True)
command = sys.stdin.buffer.readline().strip()
current = os.get_terminal_size()
print(f'{command.decode("ascii")}={current.lines}x{current.columns}', flush=True)
