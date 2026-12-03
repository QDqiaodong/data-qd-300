"""Minimal TerminalRelay demo: a clean handoff, then continuing past a gap."""
import sys
import time

from terminal_session import TerminalRelay

CHILD = (
    'import sys;'
    'print("welcome", flush=True);'
    'sys.stdin.readline();'
    'sys.stdout.write("".join(f"row{i:03d}\\n" for i in range(3)));'
    'sys.stdout.flush();'
    'sys.stdin.readline();'
    'sys.stdout.write("".join(f"row{i:03d}\\n" for i in range(3, 33)));'
    'sys.stdout.flush()'
)
WELCOME = len('welcome\n')
BURST_ONE = WELCOME + 3 * len('row000\n')
TOTAL = BURST_ONE + 30 * len('row000\n')


def settle(relay, captured_end):
    while relay.output_bounds()[1] < captured_end:
        time.sleep(0.01)


def main():
    command = [sys.executable, '-B', '-c', CHILD]
    with TerminalRelay(command, capacity=64) as relay:
        first = relay.takeover()
        kind, start, end, data = first.read()
        first.confirm(end)
        print(f'first:  {kind} [{start},{end}) {data!r} -> confirm({end})')

        second = relay.takeover()  # normal handoff: continues at the confirmed byte
        second.write(b'go\n')      # already caught up, input is accepted
        settle(relay, BURST_ONE)
        kind, start, end, data = second.read()
        print(f'second: {kind} [{start},{end}) {data!r} (no gap)')

        second.write(b'more\n')    # 210 more bytes overflow the 64-byte ring
        relay.wait()
        settle(relay, TOTAL)

        third = relay.takeover()   # the confirmed prefix fell out of retention
        kind, start, end, data = third.read()
        print(f'third:  {kind} [{start},{end}) dropped bytes are reported, not skipped')
        kind, start, end, data = third.read()
        print(f'third:  {kind} [{start},{end}) {data[:14]!r}... continues with retained bytes')
        kind, start, end, data = third.read()
        print(f'third:  {kind} [{start},{end}) child exited, the stream stays readable')


if __name__ == '__main__':
    main()
