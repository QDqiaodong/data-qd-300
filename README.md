# Local POSIX terminal sessions

`TerminalSession` starts a trusted local command with stdin, stdout and stderr attached to a real POSIX pseudoterminal in raw mode. `resize(rows, columns)` updates the device window size visible to the child. `write` supplies bytes, `read` distinguishes an idle timeout from end-of-stream, and `wait` reports the child exit status. A caller can still drain kernel-buffered output after exit; sending new bytes to an exited child fails. Use the context manager to close descriptors and reap the direct child.

Use one caller per session. Reads may split records, and a timed-out write can deliver a prefix. This adapter supplies a terminal device for stdio and window-size queries. It does not establish controlling-terminal job control or manage descendants. Output is available while the session remains open and depends on the kernel PTY buffer.

## Operator handoff with TerminalRelay

`TerminalRelay(command, *, capacity, rows=24, columns=80)` runs the same kind of session, but a background thread keeps capturing output into a bounded ring of `capacity` bytes even while nobody reads, so a relief operator can take over a program that is still printing. Output bytes are numbered from 0 in capture order and `relay.output_bounds()` reports the retained `(retained_from, captured_end)` window.

`relay.takeover()` retires the current handle and returns a fresh one. The new handle replays from the last confirmed byte, and its immutable `catchup_end` marks the output position at handoff. `handle.read()` returns `(kind, start, end, data)` tuples: `'data'` bytes, a `'gap'` when retention was exceeded (reported at the actual position, never skipped silently), or `'eof'` once an exited child's tail is drained. `handle.confirm(offset)` keeps acknowledged bytes from being replayed to the next operator; bytes handed over but not confirmed are delivered again. Writes and resizes are refused with `HandoffError` (`reason='pending_replay'`) until the new operator confirms up to `catchup_end`. A takeover also revokes a blocked old write within 2 seconds, reporting the exact delivered prefix via `reason='superseded'` and the exception's `written` attribute; bytes already in the PTY are never flushed, replayed or resubmitted.

Minimal runnable example (`python3 demo_relay.py`):

```python
import sys, time
from terminal_session import TerminalRelay

CHILD = ('import sys;print("welcome", flush=True);sys.stdin.readline();'
         'sys.stdout.write("".join(f"row{i:03d}\\n" for i in range(3)));sys.stdout.flush();'
         'sys.stdin.readline();'
         'sys.stdout.write("".join(f"row{i:03d}\\n" for i in range(3, 33)));sys.stdout.flush()')

def settle(relay, end):
    while relay.output_bounds()[1] < end:
        time.sleep(0.01)

with TerminalRelay([sys.executable, '-B', '-c', CHILD], capacity=64) as relay:
    first = relay.takeover()
    kind, start, end, data = first.read()      # ('data', 0, 8, b'welcome\n')
    first.confirm(end)                         # acknowledged bytes are not replayed

    second = relay.takeover()                  # normal handoff at the confirmed byte
    second.write(b'go\n')                      # caught up already, input accepted
    settle(relay, 29)
    print(second.read())                       # ('data', 8, 29, b'row000\nrow001\nrow002\n')

    second.write(b'more\n')                    # 210 more bytes overflow the 64-byte ring
    relay.wait()
    settle(relay, 239)

    third = relay.takeover()                   # confirmed prefix fell out of retention
    print(third.read())                        # ('gap', 8, 175, b'') — reported, not skipped
    print(third.read())                        # ('data', 175, 239, b'\nrow024\nrow025\n...') continues
    print(third.read())                        # ('eof', 239, 239, b'')
```

Expected output:

```text
('data', 8, 29, b'row000\nrow001\nrow002\n')
('gap', 8, 175, b'')
('data', 175, 239, b'\nrow024\nrow025\nrow026\nrow027\nrow028\nrow029\nrow030\nrow031\nrow032\n')
('eof', 239, 239, b'')
```

## Run locally

Python 3.9+ with the standard library on a POSIX system providing `/dev/ptmx` or the platform equivalent. The demo starts an included synthetic worker that checks its terminal and reports its actual viewport.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

Expected demonstration output:

```text
ready=24x80 resized=40x100 final_output=drained exit=0 post_exit_input=rejected
```
