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

## Bounded concurrent diagnostics with DiagnosticBatch

`DiagnosticBatch(*, max_active, output_limit)` runs several trusted local diagnostic commands concurrently without a shell, containers or privileges. `max_active` (1–8) bounds the number of jobs that hold a global PTY/device slot at once; `output_limit` (1–65,536) is the fixed per-job byte retention. A batch accepts at most 64 jobs.

`batch.submit(job_id, target, command, *, rows=24, columns=80)` validates its arguments and returns a `DiagnosticJob` handle immediately. Each started job gets a real raw-mode PTY whose initial window size the command can query, with stdout and stderr collected through that single PTY. The root command runs as the leader of its own session and process group; every descendant stays in that group. Two scheduling rules apply:

- **Global slots:** at most `max_active` jobs are active at the same time.
- **Target exclusivity:** a `target` names a device. Jobs on the same target run strictly in submission order. When a target's queued head cannot start because the device is busy, the scheduler skips it and starts free-target jobs into the remaining global slots.

A root command may exit while a background helper keeps operating the device (even after closing its PTY descriptors). Neither the root exit nor PTY EOF alone frees the device: the slot is released only once every process in the job's group has stopped, the PTY's readable tail has been captured and the session descriptors are closed. Helpers that exit naturally advance scheduling on their own. After the root exits, the set of surviving helpers is frozen; any process spawned into the group afterwards is killed, so no new work can begin once the root is gone.

`job.state()` is one of `queued`, `running` (including teardown) or `finished`. `job.wait(*, timeout=2)` returns an immutable result dict — `outcome` is `exited`, `start_failed` or `cancelled`; `exit_code` is the root's real exit value (a negative signal number when it was terminated by a signal), or `None` for a start failure or a queued cancellation; `output` holds the last `output_limit` captured bytes and `dropped_bytes` counts what the retention cap discarded. Retention is a fixed-size ring, so retained memory never grows with the total output. `job.cancel()` returns `True` once for the first accepted cancellation of an unfinished job and `False` otherwise; cancelling an active job terminates the whole group (`SIGTERM`, then `SIGKILL` after a grace period), finishing teardown within three seconds even for `SIGTERM`-ignoring helpers. A root that exited naturally keeps its real exit value under a `cancelled` outcome.

Minimal runnable example (`python3 -B demo_batch.py`):

```python
import sys
from terminal_session import DiagnosticBatch

with DiagnosticBatch(max_active=2, output_limit=2048) as batch:
    # A binary that cannot be executed is reported, not raised, and its
    # slot is released so later jobs can still be scheduled.
    broken = batch.submit('pump-bad', 'pump',
                          ['/nonexistent/diagnostic-tool', '--flag'])
    healthy = batch.submit('fan-check', 'fan',
                           [sys.executable, '-B', '-c', 'print("fan nominal")'])
    print(broken.wait(timeout=5)['outcome'])   # 'start_failed', exit_code None
    print(healthy.wait(timeout=5)['output'])   # b'fan nominal\n'

    soak = batch.submit('pump-soak', 'pump',
                        [sys.executable, '-B', '-c', 'import time; time.sleep(30)'])
    soak.cancel()                              # True on the first acceptance
    soak.cancel()                              # False afterwards
    print(soak.wait(timeout=5)['outcome'])     # 'cancelled'
# Handles remain readable after close(); repeated waits return equal dicts.
```

Expected output:

```text
start_failed
b'fan nominal\n'
True
False
cancelled
```

`batch.close()` (also used by the context manager) is idempotent: it rejects further submissions, cancels queued jobs without starting them, cancels and fully tears down every active job, and returns only after all of that completes. Handles returned before close still expose their final results afterwards.

## Run locally

Python 3.9+ with the standard library. `TerminalSession` and `TerminalRelay` work on a POSIX system providing `/dev/ptmx` or the platform equivalent; `DiagnosticBatch` is a Linux interface and additionally uses `/proc` to track each job's process group. The demos start included synthetic workers that check their terminals and report their actual viewport.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
.venv/bin/python -B demo_relay.py
.venv/bin/python -B demo_batch.py
```

Expected `demo.py` output:

```text
ready=24x80 resized=40x100 final_output=drained exit=0 post_exit_input=rejected
```

The batch acceptance tests drive real subprocesses (including a `SIGTERM`-ignoring helper that closes its PTY descriptors) and observe process lifetimes directly through `/proc`, rather than trusting the job state fields alone.
