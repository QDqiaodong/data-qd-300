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

## Two-reader crosscheck before a device state change

`batch.submit_crosscheck(job_id, target, channels, primary, witness, verify, *, scratch_dir, rows=24, columns=80)` validates its arguments and returns a crosscheck handle immediately. It counts as one of the batch's 64 submissions, shares the same `job_id`/target/ordering space as ordinary jobs, and raises `ValueError` (without creating a job) for the same invalid-argument, duplicate-ID and capacity cases as `submit`. `channels` is an integer from 1 to 524,288 (booleans are rejected), and `scratch_dir` is a string or `os.PathLike` naming an existing local directory used only for this check's temporary report files. The three commands are trusted local argv validated with the ordinary argv rules.

The whole check occupies `target` continuously from submission until final teardown. Earlier ordinary jobs on that target run first; later ones wait even when a global PTY slot is free, while jobs on other targets still take free slots. The three stages run strictly in order — `primary`, then `witness`, then at most one `verify` — each in its own real raw PTY with the existing process-group teardown and PTY-tail retention rules, and each stage only acquires a PTY slot when it is actually ready to run (the device is held across the gaps). It works with `max_active=1`.

`primary` and `witness` each receive an independent writable descriptor named by `DIAGNOSTIC_SAMPLE_FD`. Reports are streams of 5-byte records: four little-endian unsigned address bytes plus one status byte (`0` or `1`). Each side must report every address from `0` to `channels-1` exactly once, in any order, and write boundaries need not align with records; only bytes on the report descriptor are compared, while PTY output is captured normally. A side is valid only when its report channel ends, every record is in range with a legal status and no duplicates or missing/extra data, the channel read did not fail, and the stage itself finished with exit value 0. Invalid, truncated, duplicate or unreadable reports make that side invalid even though its real process and PTY result is kept. The primary must finish validly before the witness starts; a missing, failed or invalid side makes the check `indeterminate` and forbids any verify, so a half-received report can never drive one.

When both sides are valid, their statuses are compared in the calling Python process. If every address agrees the check ends as a match and `verify` never runs. Otherwise the smallest differing address is selected and passed to `verify` (which gets no report descriptor) as the decimal `DIAGNOSTIC_MISMATCH_CHANNEL`, before any ordinary diagnostic can modify the device. Temporary report bytes live under `scratch_dir`, never accumulating more than 6 MiB, and are removed before the final result is published or returned; a maximum-size check keeps the Python-heap peak increase under 4 MiB.

`handle.state()`, `handle.wait(*, timeout=2)` and `handle.cancel()` follow the ordinary job's state names, timeout range and first-cancel return value; started stages and the gaps between them are all `running`. `wait` returns an immutable dict — repeated waits return independent copies — with `verdict`, `reason`, `channel` and `primary`/`witness`/`verify` stage results. An attempted stage carries the ordinary result format (including `start_failed`); an unattempted stage is `None`.

- `verdict='match'` — both reports valid and identical; `reason` and `channel` are `None`, `verify` is `None`.
- `verdict='mismatch'` — both valid with a difference; `channel` is the smallest differing address. `reason=None` when verify exited 0, otherwise `verify_failed`; the proven difference and verify's real result are both retained.
- `verdict='indeterminate'` — a side could not start, exited non-zero (`primary_failed`/`witness_failed`) or exited 0 with an invalid report (`primary_invalid`/`witness_invalid`); `channel` is `None` and verify never runs.
- `verdict='cancelled'` — cancellation accepted before the final result; `reason`/`channel` are `None`, finished stages keep their real results, and a queued cancellation starts nothing. The device changes hands only after the current process group stops, the PTY tail is handled and descriptors close.

Minimal runnable example (`python3 -B demo_crosscheck.py`), using the included `crosscheck_worker.py`:

```python
import json, sys, tempfile
from terminal_session import DiagnosticBatch

workdir = tempfile.mkdtemp()
scratch = tempfile.mkdtemp(dir=workdir)
channels = 8
primary_states = [0, 1, 0, 1, 1, 0, 1, 0]
device = f'{workdir}/device.json'
json.dump(primary_states, open(device, 'w'))

def spec(name, states, order, **kw):
    path = f'{workdir}/{name}'
    data = {'channels': channels,
            'records': [[a, states[a]] for a in order], 'chunk_size': 3}
    data.update(kw)
    json.dump(data, open(path, 'w'))
    return path

py = sys.executable
worker = 'crosscheck_worker.py'
with DiagnosticBatch(max_active=2, output_limit=2048) as batch:
    witness_states = list(primary_states)
    witness_states[2] ^= 1            # a real difference at channel 2
    check = batch.submit_crosscheck(
        'rack-check', 'rack-a', channels,
        [py, '-B', worker, 'sample', spec('p.json', primary_states, range(channels))],
        [py, '-B', worker, 'sample', spec('w.json', witness_states, reversed(range(channels)))],
        [py, '-B', worker, 'verify', device, f'{workdir}/verify.log'],
        scratch_dir=scratch)
    result = check.wait(timeout=10)
    print(result['verdict'], result['reason'], result['channel'])
    # mismatch None 2  -> verify ran once on the smallest differing channel
```

## Rotating one controlling terminal with JobControlTerminal

One console window may have to serve several interactive diagnostics in turn. `JobControlTerminal(*, rows=24, columns=80)` owns a single pseudoterminal whose slave is a genuine controlling terminal. A private session leader forms the idle foreground process group while no job owns the console, so the console always has a real foreground group. Each started job runs in its own process group and takes the foreground while it owns the console. Stopping a job saves its complete termios and hands the console back to the idle group in the initial modes (`ICANON`, `ECHO`, `ISIG`, `VINTR` = Ctrl-C, `VSUSP` = Ctrl-Z), so the next program never inherits the previous one's terminal settings, and the paused program is restored exactly when resumed.

`terminal.start(job_id, command, *, timeout=2)` starts a trusted local argv on an idle console and returns `{'pid', 'pgid'}`. It raises `ConsoleError(reason='busy')` when a job already owns the console (the command is not run), and `ValueError` for bad arguments, a reused `job_id`, or a ninth started job. Exactly events that fail to start may be retried under the same ID; a job that did start keeps its ID until the session closes. `terminal.write(data, *, timeout=2)` delivers 1–4096 bytes to the real PTY (`no_foreground` when idle, `input_timeout` with the delivered prefix in the exception's `written`); control bytes are interpreted by the kernel under the current mode. `terminal.read(*, timeout=2)` returns up to 4096 available bytes and raises `TimeoutError` when idle rather than reporting EOF.

### The readiness protocol

A diagnostic that has an initialisation phase that must not touch the terminal gets a private bidirectional descriptor named by the environment variable `DIAGNOSTIC_READY_FD`. It writes one byte `b'R'` when ready, waits for the session to write `b'G'`, then closes the descriptor and uses the terminal. `start` returns only after the job's process group is the kernel's real foreground group, the terminal is in its initial mode, and `b'G'` has been released — so the program can immediately `open('/dev/tty')` and query `tcgetpgrp`. Failures restore the idle foreground and initial modes, reclaim the candidate process, and leave any previously stopped job untouched:

- `exec_failed` — the executable could not be started; `errno` keeps the system error (e.g. `ENOENT` for a missing interpreter).
- `ready_failed` — the program ran but exited or wrote an invalid first byte before `b'R'`.
- `ready_timeout` — no readiness arrived within `timeout` (0 means do not wait).

### Stopping, waiting and resuming

`terminal.wait(job_id, *, timeout=2)` waits for the job to stop or exit; a still-running job raises `TimeoutError`. It returns `{'state', 'signal', 'exit_code'}`: `'stopped'` carries the real stop signal and `exit_code=None`, `'exited'` carries `signal=None` and the real exit value (negative for a signal death). A stop is confirmed from the true kernel state; only then is the job's termios saved, the idle foreground restored, result published and `wait` returns. The same result can be read repeatedly. `terminal.resume(job_id)` continues a stopped job on an idle console, restoring that job's full termios and its group to the foreground before the process runs again; a busy console reports `busy`, an exited job `not_stopped`, and an unknown ID `ValueError`. `close()` is idempotent, kills and reaps running or stopped jobs, closes the whole terminal, and afterwards every public method reports `closed` for valid arguments.

Minimal runnable example (`python3 -B demo_job_control.py`):

```python
import os, sys, termios
from terminal_session import JobControlTerminal, ConsoleError

A = (
    "import os,termios\n"
    "fd=int(os.environ['DIAGNOSTIC_READY_FD'])\n"
    "os.write(fd,b'R'); assert os.read(fd,1)==b'G'; os.close(fd)\n"
    "tty=os.open('/dev/tty',os.O_RDWR)\n"
    "a=termios.tcgetattr(tty); a[3]&=~(termios.ECHO|termios.ICANON)\n"
    "a[6][termios.VINTR]=b'\\x1d'; termios.tcsetattr(tty,termios.TCSANOW,a)\n"
    "print(f'A fg={os.tcgetpgrp(tty)}',flush=True)\n"
    "while True:\n"
    "    b=os.read(tty,1)\n"
    "    if b: print(f'A read={b.hex()}',flush=True)\n"
)

with JobControlTerminal() as term:
    started = term.start('A', [sys.executable, '-B', '-c', A])
    term.write(b'\x1a')                       # real Ctrl-Z pauses A
    print(term.wait('A', timeout=2))          # stopped, signal=20, exit_code=None
    print(os.tcgetpgrp(term._master) != started['pgid'])  # idle group in front
    print(termios.tcgetattr(term._master)[6][termios.VINTR])  # b'\x03'
    try:
        term.write(b'x')                      # idle: refused, never queued
    except ConsoleError as error:
        print(error.reason)                   # no_foreground
```

The demo continues by starting `B` on the same console (it sees the initial mode and only the line sent to it, then exits `-SIGINT` on Ctrl-C), resuming `A` (same PID, its own saved `VINTR`, so Ctrl-C is ordinary input and only Ctrl-] ends it), and finally showing an `exec_failed` candidate that leaves the console undisturbed.

## Hot-reloadable local diagnostic gateway with terminal_gateway.py

`DiagnosticGateway(directory, commands, *, max_running=2, output_limit=4096)` lets the duty system run trusted diagnostics through one Unix stream socket at `gateway.address` (the fixed path `directory/gateway.sock`); new and old clients use that same path for the whole instance lifetime. The caller supplies a command table of 1–32 exact names mapped to argv lists, validated with the same label/argv rules as `DiagnosticBatch` (name and `request_id`: 1–64 character strings; argv: 1–32 non-empty strings of at most 4096 characters without NUL). `max_running` (1–8) is the global PTY slot budget shared by every generation, and `output_limit` (1–65,536) is the per-diagnostic retained tail. Only same-uid local peers are accepted (`AF_UNIX` plus `SO_PEERCRED`).

Each socket connection carries one UTF-8 JSON object and one newline (frame at most 4096 bytes including the newline) and receives one framed object before closing:

- `{'op': 'submit', 'request_id': ..., 'name': ...}` succeeds with `{'ok': true, 'generation': int, 'pid': int}`, where `pid` is the **diagnostic** process. A repeated `(request_id, name)` replays the original receipt even when the name has left the current command table or the diagnostic has already exited; the same id with a different name returns `id_conflict`. For a new id the checks run in the prescribed order: `unknown_name` (the current generation's table) → `capacity` (at most 64 retained records) → `busy` (all global slots held) → `start_failed` (the argv cannot be executed). Every failure is `{'ok': false, 'reason': ...}` and keeps neither the id nor a slot, so the request can be retried. A frame that is not a valid request, has wrong types/keys, or is too long gets `invalid_request` and starts nothing.
- `{'op': 'status', 'request_id': ...}` returns `unknown_request` for an unknown id, or `{'ok': true, 'generation', 'pid', 'state': 'running'}`; once finalized it adds `state: 'finished'`, the real `exit_code` (negative signal number), `output_b64` (standard Base64 of the last `output_limit` bytes of the original raw 24×80 PTY, each captured byte counted once) and `dropped_bytes`. The result is published and the global slot released only after the child exit is obtained and reaped, the PTY tail is drained and the session closed; records stay readable repeatedly.

`gateway.active()` returns `{'generation': int, 'pid': int}` for the current real **control process** (initial generation 1). `gateway.replace(commands, *, probe, timeout=2)` starts an actual new candidate control process; that candidate runs the trusted `probe` argv exactly once (the timeout uses the `DiagnosticBatch` finite 0–30 second range and is counted from candidate launch). A zero probe exit publishes the candidate: the old control process is shut down, truly exited and reaped, and only then does the candidate bind the same socket path, and the call returns the new `{'generation', 'pid'}`. While the probe is pending the old generation keeps serving submissions/queries and its diagnostics keep capturing. A probe that cannot execute or exits non-zero raises `GatewayUpdateError('probe_failed', candidate_pid=<started candidate pid>)`; a deadline miss raises `GatewayUpdateError('probe_timeout', candidate_pid=...)`; a candidate that itself fails to launch raises `GatewayUpdateError('start_failed', candidate_pid=None)`. On failure the old generation, its PID and the socket address are unchanged and the candidate and probe processes are reclaimed before the error is raised. Every legal attempt allocates the next generation number (failures consume it too); at most the initial generation plus 8 attempts are allowed. Diagnostics accepted by a retired generation keep their original PID, PTY and progress, and their slots count against the shared `max_running` until they finish teardown; upgrades never wait for running diagnostics. The gateway is a context manager with an idempotent `close()` that terminates and reaps all diagnostics, probes and control processes and removes the socket file.

Minimal runnable example (`python3 -B demo_gateway.py`):

```python
import base64, json, socket, sys, tempfile, time
from terminal_gateway import DiagnosticGateway

PY = sys.executable

def call(address, payload):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15)
    s.connect(address)
    s.sendall(json.dumps(payload).encode() + b'\n')
    buf = b''
    while b'\n' not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf.split(b'\n', 1)[0])

def submit_retry(address, request_id, name):
    # A client may disconnect before reading the receipt; retrying the same
    # (id, name) is safe: the gateway replays the original acceptance.
    for _ in range(5):
        try:
            return call(address, {'op': 'submit', 'request_id': request_id,
                                 'name': name})
        except OSError:
            time.sleep(0.1)
    raise RuntimeError('gateway unreachable')

with DiagnosticGateway(tempfile.mkdtemp(prefix='gw-example-'),
                       {'ping': [PY, '-B', '-c', 'print("pong-v1")']},
                       max_running=2, output_limit=4096) as gw:
    print(gw.active())                       # {'generation': 1, 'pid': <control pid>}
    receipt = submit_retry(gw.address, 'ping-1', 'ping')
    print(receipt)                           # {'ok': True, 'generation': 1, 'pid': <diag pid>}
    while True:
        st = call(gw.address, {'op': 'status', 'request_id': 'ping-1'})
        if st['state'] == 'finished':
            print(base64.b64decode(st['output_b64']))   # b'pong-v1\n'
            break
        time.sleep(0.02)

    gw.replace({'ping': [PY, '-B', '-c', 'print("pong-v2-new-table")']},
               probe=[PY, '-B', '-c', 'import sys; print("probe ok"); sys.exit(0)'],
               timeout=5)
    print(submit_retry(gw.address, 'ping-1', 'ping'))
    # Same original receipt: {'ok': True, 'generation': 1, 'pid': <original diag pid>}
    print(submit_retry(gw.address, 'ping-2', 'ping')['generation'])  # 2

print('socket removed:', not __import__('os').path.exists(gw.address))
```

Expected output (PIDs vary):

```text
{'generation': 1, 'pid': 12345}
{'ok': True, 'generation': 1, 'pid': 12360}
b'pong-v1\n'
probe ok
{'generation': 2, 'pid': 12401}
{'ok': True, 'generation': 1, 'pid': 12360}
2
gateway closed; socket file removed: True
```

The full acceptance scenario — a probe fixture parked on ready/release files, a write-and-disconnect legacy submit confirmed by its startup record, a non-zero probe ending in `probe_failed` with the candidate reaped and the active generation unchanged, a successful upgrade with a duplicate resend while the candidate is parked, a real 128 KiB PTY burst captured during the probe, post-switch `unknown_name`/`busy`/`id_conflict` checks, the legacy tail with exit 7 and exact `dropped_bytes`, and close cleanup — is in `test_terminal_gateway.py` with the `gateway_fixture.py` local fixtures.

## Binary evidence snapshots (evidence_budget / DIAGNOSTIC_EVIDENCE_FD)

Some diagnostics produce a device snapshot that the archiver must collect byte-for-byte, separately from the human-readable PTY tail. `DiagnosticGateway(..., evidence_budget=0)` adds a gateway-wide staging budget of `0..8 MiB`, billed by evidence **body** bytes. A `submit` frame may additionally carry an integer `evidence_limit` (`1..1 MiB`) reserving that many bytes for one snapshot:

```json
{"op": "submit", "request_id": "snap-1", "name": "device-snapshot", "evidence_limit": 65536}
```

Omitting `evidence_limit` runs the old request shape exactly (no evidence descriptor, no quota). The accepted identity of a request is `(request_id, name, evidence_limit)`: a resend with the same id/name but a different (or omitted) limit is `id_conflict`, and the same `(id, name, limit)` replays the original receipt and starts the diagnostic exactly once. For a new id the checks keep their old order — name (`unknown_name` in the current generation table) → record count (`capacity`) → global running slot (`busy`) — and only then the evidence quota. If `reserved_running_limits + retained_body_bytes + evidence_limit > evidence_budget` the reply is `{'ok': false, 'reason': 'evidence_capacity'}`: the command is never started and no id, slot or reservation is left behind. A start failure withdraws the reservation too. Concurrent admits are serialized, so the budget can never be over-committed; a duplicate of an in-flight id reserves once and waits for the same verdict.

A request with `evidence_limit` receives one extra independent writable descriptor, numbered in the environment variable `DIAGNOSTIC_EVIDENCE_FD`; stdin, stdout and stderr stay on the same raw 24×80 PTY as before. The evidence stream is `8` unsigned big-endian body-length bytes followed by the raw body (empty body and arbitrary binary values allowed). A trusted diagnostic writes in order, at most 4096 bytes per `write`, continuing after short writes, never seeks/truncates and never hands the descriptor to another process; if a write hits a capacity error it may stop evidence writing and still finish its PTY output and exit. The gateway drains the evidence pipe on a dedicated bounded capture thread while the PTY monitor keeps draining the terminal; per running evidence job the gateway keeps only the 8-byte header, counters and 4096-byte I/O chunks in memory and streams the body prefix into a private bounded spool file, so an arbitrarily long evidence stream cannot grow gateway memory.

Evidence is finalized only after the diagnostic exits and the job's PTY teardown completes; the first `status` reply that reports `finished` has already settled the verdict and quota. Settlement rules:

- declared length **or** actual body length greater than `evidence_limit` → `overflow`;
- fewer than 8 header bytes, declared length != actual length, or a capture failure → `invalid_evidence`;
- otherwise the framing is valid: the body is published with its length and lowercase SHA-256.

Neither failure ever publishes a half body; the whole reservation is refunded at settlement. A valid snapshot changes the charge from the reserved `evidence_limit` to the actual body length. The real exit code and the exact bounded PTY tail/`dropped_bytes` are still returned by `status` unchanged — evidence bytes and terminal bytes are independent captures.

### Reading and confirming on the gateway object

The archive side uses the in-process Python API (not the socket):

```python
reader = gateway.open_evidence(request_id)   # independent handle, from byte 0
reader.size                                   # body length in bytes
reader.sha256                                 # lowercase hex SHA-256 of the body
chunk = reader.read(max_bytes=32768)         # 1..65536; b'' after the body ends
receipt = reader.receipt()                    # 64-char HMAC credential, only after ALL body bytes were read
reader.close()                                # or `with gateway.open_evidence(...) as reader:`
```

Every handle has its own position; different handles read the same immutable published body independently, and up to 8 handles may be open per evidence item. `reader.receipt()` raises `EvidenceError('incomplete')` until that handle has delivered the whole body; the same evidence yields the same credential on every complete read. After the archive has saved the bytes it calls `gateway.confirm_evidence(request_id, receipt)`: the first valid confirmation returns `True`, makes further `open_evidence` calls fail with `archived`, and re-presenting the same credential returns `False`; a mismatched credential raises `EvidenceError('invalid_receipt')`; confirming an unknown id raises `EvidenceError('unknown_request')`. A receipt from one request cannot confirm another (the credential binds `request_id` and body hash to a per-gateway random secret).

Quota is released only when the evidence is **confirmed and its last read handle closes**; already-open handles keep reading the frozen body after confirmation. `open_evidence` raises `EvidenceError` with `reason` `unknown_request`, `not_requested` (the submit omitted `evidence_limit`), `pending` (still running/tearing down), `archived` (already confirmed), `reader_capacity` (8 handles open), or the terminal verdicts `overflow`/`invalid_evidence`. `confirm_evidence`/`open_evidence` on a closed gateway and `read()`/`receipt()` on a closed gateway or handle raise `EvidenceError('closed')`; `close()` is idempotent and tears down capture threads, descriptors and the spool directory. Request ids use the same 1–64-character label rule as the socket and invalid ids raise `ValueError`. Evidence and occupancy live in the supervisor `DiagnosticGateway` instance, so a control-process `replace` keeps every evidence item, handle state and quota charge; evidence is discarded when the gateway instance closes.

**Reading halfway and recovering:** a reader that fails or is abandoned after a partial read simply `close()` it (a `with` block does this on exception). The snapshot stays published and its quota stays charged — an unconfirmed partial read never releases space. Open a fresh handle with `open_evidence(request_id)` and read from byte zero again; only a complete read yields a receipt, and only a matching `confirm_evidence` plus closing the final handle returns the bytes to the budget for the next diagnostic.

Minimal runnable example (also in `demo_evidence.py`, which prints read lengths, SHA-256, pre/post-archive admission and the `overflow`/`invalid_evidence` exit codes and tails):

```python
import base64, hashlib, json, os, socket, sys, tempfile, time
from terminal_gateway import DiagnosticGateway

PY = sys.executable
CHILD = (
    "import os,struct,sys\n"
    "fd=int(os.environ['DIAGNOSTIC_EVIDENCE_FD'])\n"
    "body=bytes((i*7+3)%256 for i in range(4096))\n"
    "os.write(fd,struct.pack('>Q',len(body)))\n"
    "view=memoryview(body)\n"
    "while view:\n"
    "    n=os.write(fd,view[:4096]); view=view[n:]\n"
    "print('snapshot tail marker',flush=True)\n"
)

def call(address, payload):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(15)
    sock.connect(address)
    sock.sendall(json.dumps(payload).encode() + b'\n')
    buf = b''
    while b'\n' not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            break
        buf += chunk
    sock.close()
    return json.loads(buf.split(b'\n', 1)[0])

with DiagnosticGateway(tempfile.mkdtemp(prefix='ev-readme-'),
                      {'snap': [PY, '-B', '-c', CHILD]},
                      max_running=1, output_limit=4096,
                      evidence_budget=1 << 20) as gw:
    call(gw.address, {'op': 'submit', 'request_id': 'snap-1',
                      'name': 'snap', 'evidence_limit': 4096})
    while True:
        status = call(gw.address, {'op': 'status', 'request_id': 'snap-1'})
        if status.get('state') == 'finished':
            print('exit', status['exit_code'],
                  'tail', base64.b64decode(status['output_b64'])[-24:])
            break
        time.sleep(0.02)

    reader = gw.open_evidence('snap-1')
    data = b''
    while True:
        chunk = reader.read(32768)
        if not chunk:
            break
        data += chunk
    print('size', reader.size, 'read', len(data), 'sha256', reader.sha256,
          'digest_ok', hashlib.sha256(data).hexdigest() == reader.sha256)
    receipt = reader.receipt()          # available only after the full read
    print('confirm', gw.confirm_evidence('snap-1', receipt))  # True
    reader.close()                      # confirmed + last handle -> quota freed
```

The two mandated acceptance flows — the quota/archive/reader lifecycle with a 1 MiB binary body, a partial reader, the refused full-budget `B` that never starts, the legacy no-evidence run, reopen/full-hash/confirm with a concurrent opening reader, and same-id `B` retry verified from the start log; and the exactly-at-limit / one-byte-over / declared-vs-actual fixtures with their exit codes and tails — are in `test_evidence_gateway.py` driven by `evidence_fixture.py`.

## Run locally

Python 3.9+ with the standard library. `TerminalSession` and `TerminalRelay` work on a POSIX system providing `/dev/ptmx` or the platform equivalent; `DiagnosticBatch` and `JobControlTerminal` are Linux interfaces and additionally use `/proc`/a controlling-terminal session. The demos start included synthetic workers that check their terminals and report their actual viewport.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
.venv/bin/python -B demo_relay.py
.venv/bin/python -B demo_batch.py
.venv/bin/python -B demo_job_control.py
.venv/bin/python -B demo_gateway.py
.venv/bin/python -B demo_evidence.py
```

The gateway suite can also be run on its own:

```sh
python3 -B -m unittest test_terminal_gateway -v
python3 -B -m unittest test_evidence_gateway -v
```

Expected `demo.py` output:

```text
ready=24x80 resized=40x100 final_output=drained exit=0 post_exit_input=rejected
```

The batch acceptance tests drive real subprocesses (including a `SIGTERM`-ignoring helper that closes its PTY descriptors) and observe process lifetimes directly through `/proc`, rather than trusting the job state fields alone. The `JobControlTerminal` acceptance tests (`test_job_control_terminal.py`) drive the readiness protocol over a real controlling `dev/ptmx`/`/dev/tty`, verify the kernel foreground group and termios through the master descriptor, send real Ctrl-Z/Ctrl-C/Ctrl-] bytes, and confirm reclaimed candidates and stopped jobs through `/proc`.
