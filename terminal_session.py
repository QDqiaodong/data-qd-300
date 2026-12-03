"""Attach a local interactive child to a POSIX pseudoterminal."""
import errno
import math
import os
import pty
import select
import signal
import struct
import subprocess
import termios
import threading
import time
import tty
from fcntl import ioctl


class TerminalSession:
    def __init__(self, command, *, rows=24, columns=80):
        size = self._size(rows, columns)
        master, slave = pty.openpty()
        try:
            tty.setraw(slave)
            ioctl(slave, termios.TIOCSWINSZ, size)
            os.set_blocking(master, False)
            self._child = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave)
        except BaseException:
            os.close(master)
            os.close(slave)
            raise
        # Some PTY drivers discard queued output when the last slave closes.
        # Keep it open until the direct child has exited and its output is drained.
        self._slave = slave
        self._master = master
        self._eof = False

    @staticmethod
    def _size(rows, columns):
        if any(type(n) is not int or not 1 <= n <= 65535 for n in (rows, columns)):
            raise ValueError('rows and columns must be positive unsigned short values')
        return struct.pack('HHHH', rows, columns, 0, 0)

    def _open_fd(self):
        if self._master is None:
            raise ValueError('terminal session is closed')
        return self._master

    def resize(self, rows, columns):
        size = self._size(rows, columns)
        if self._child.poll() is not None:
            raise BrokenPipeError('terminal child has exited')
        ioctl(self._open_fd(), termios.TIOCSWINSZ, size)

    def write(self, data, *, timeout=2):
        """Write to the PTY. A timeout can leave a prefix delivered."""
        fd = self._open_fd()
        with memoryview(data).cast('B') as view:
            deadline = time.monotonic() + timeout
            written = 0
            while written < len(view):
                if self._eof or self._child.poll() is not None:
                    raise BrokenPipeError('terminal child has exited')
                _, ready, _ = select.select([], [fd], [], max(0, deadline - time.monotonic()))
                if not ready:
                    raise TimeoutError(f'terminal input timed out after writing {written} bytes')
                try:
                    written += os.write(fd, view[written:])
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f'terminal input timed out after writing {written} bytes') from None

    def read(self, *, timeout=2):
        """Return available bytes, b'' for EOF, or raise TimeoutError while idle."""
        fd = self._open_fd()
        if self._eof:
            return b''
        deadline = time.monotonic() + timeout
        while True:
            exited = self._child.poll() is not None
            delay = 0 if exited else min(0.05, max(0, deadline - time.monotonic()))
            if select.select([fd], [], [], delay)[0]:
                try:
                    data = os.read(fd, 4096)
                    if data:
                        return data
                except BlockingIOError:
                    pass
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
            if exited:
                os.close(self._slave)
                self._slave = None
                self._eof = True
                return b''
            if time.monotonic() >= deadline:
                raise TimeoutError('terminal output timed out')

    def wait(self, *, timeout=2):
        return self._child.wait(timeout=timeout)

    def close(self):
        if self._master is None:
            return
        os.close(self._master)
        self._master = None
        if self._slave is not None:
            os.close(self._slave)
            self._slave = None
        if self._child.poll() is None:
            self._child.terminate()
            try:
                self._child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self._child.kill()
                self._child.wait()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class HandoffError(Exception):
    """A relay operation was refused; `reason` says why.

    One of 'closed', 'superseded', 'child_exited', 'pending_replay' or
    'input_timeout'. `written` is the exact input prefix this call had
    already delivered to the PTY (0 when the input never started).
    """

    def __init__(self, reason, written=0):
        self.reason = reason
        self.written = written
        super().__init__(f'terminal relay operation rejected: {reason}')


def _relay_timeout(timeout):
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 <= timeout <= 30:
        raise ValueError('timeout must be a finite number of seconds between 0 and 30')
    return timeout


class TerminalRelay:
    """One local terminal session that survives operator handoffs.

    Output is captured continuously from child start into a ring of
    `capacity` bytes, numbered from 0 in capture order; slow or absent
    readers never pause the capture. `takeover()` retires the current
    operator handle and returns a fresh one whose catch-up replay starts
    at the last confirmed byte.
    """

    MAX_INPUT = 1 << 20

    def __init__(self, command, *, capacity, rows=24, columns=80):
        if type(capacity) is not int or not 1 <= capacity <= 65536:
            raise ValueError('capacity must be an integer between 1 and 65536')
        size = TerminalSession._size(rows, columns)
        master, slave = pty.openpty()
        try:
            tty.setraw(slave)
            ioctl(slave, termios.TIOCSWINSZ, size)
            os.set_blocking(master, False)
            self._child = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave)
        except BaseException:
            os.close(master)
            os.close(slave)
            raise
        # Some PTY drivers discard queued output when the last slave closes.
        # Keep it open until the direct child has exited and its output is drained.
        self._slave = slave
        self._master = master
        self._capacity = capacity
        self._ring = bytearray(capacity)
        self._captured_end = 0
        self._confirmed = 0
        self._current = None
        self._capture_done = False
        self._closed = False
        self._cond = threading.Condition()
        self._capturer = threading.Thread(
            target=self._capture_main, name='TerminalRelay.capture', daemon=True)
        self._capturer.start()

    # Background capture: always drains the PTY into the bounded ring.

    def _capture_main(self):
        master = self._master
        while True:
            with self._cond:
                if self._closed:
                    return
            exited = self._child.poll() is not None
            try:
                ready, _, _ = select.select([master], [], [], 0 if exited else 0.05)
            except (OSError, ValueError):
                self._finish_capture()
                return
            data = None
            if ready:
                try:
                    data = os.read(master, 65536)
                except BlockingIOError:
                    pass
                except OSError as error:
                    if error.errno != errno.EIO:
                        self._finish_capture()
                        return
                    data = b''
            if data:
                view = memoryview(data)
                with self._cond:
                    self._append(view)
                    self._cond.notify_all()
            elif data == b'' or exited:
                self._finish_capture()
                return

    def _finish_capture(self):
        with self._cond:
            self._capture_done = True
            slave, self._slave = self._slave, None
            self._cond.notify_all()
        if slave is not None:
            os.close(slave)

    def _append(self, view):
        # Called with self._cond held.
        total = len(view)
        end = self._captured_end + total
        if total > self._capacity:
            view = view[total - self._capacity:]
        count = len(view)
        # The first retained byte of this chunk sits at absolute end - count.
        pos = (end - count) % self._capacity
        first = min(count, self._capacity - pos)
        self._ring[pos:pos + first] = view[:first]
        if first < count:
            self._ring[:count - first] = view[first:]
        self._captured_end = end

    def _copy_out(self, start, count):
        # Called with self._cond held.
        pos = start % self._capacity
        first = min(count, self._capacity - pos)
        data = bytes(self._ring[pos:pos + first])
        if first < count:
            data += bytes(self._ring[:count - first])
        return data

    def _bounds(self):
        # Called with self._cond held.
        return max(0, self._captured_end - self._capacity), self._captured_end

    def _reject_closed(self):
        if self._closed:
            raise HandoffError('closed')

    def output_bounds(self):
        """(retained_from, captured_end): the retained output window."""
        with self._cond:
            self._reject_closed()
            return self._bounds()

    def takeover(self):
        """Retire the current handle and return the next operator handle."""
        with self._cond:
            self._reject_closed()
            old = self._current
            if old is not None:
                old._superseded = True
            handle = RelayHandle(self, self._confirmed, self._captured_end)
            self._current = handle
            self._cond.notify_all()
            return handle

    def wait(self, timeout=2):
        """Exit code of the direct child, or subprocess.TimeoutExpired."""
        _relay_timeout(timeout)
        with self._cond:
            self._reject_closed()
        return self._child.wait(timeout=timeout)

    def close(self):
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
        self._capturer.join()
        with self._cond:
            master, self._master = self._master, None
            slave, self._slave = self._slave, None
        if master is not None:
            os.close(master)
        if slave is not None:
            os.close(slave)
        if self._child.poll() is None:
            self._child.terminate()
            try:
                self._child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self._child.kill()
                self._child.wait()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class RelayHandle:
    """One operator's lease on a TerminalRelay.

    `catchup_end` is the immutable captured output position at the moment
    this handle took over. Writes and resizes stay refused until the
    operator confirms having caught up to it; reads are never blocked by
    the catch-up threshold.
    """

    def __init__(self, relay, read_pos, catchup_end):
        self._relay = relay
        self._read_pos = read_pos
        self.catchup_end = catchup_end
        self._superseded = False

    def _check_current(self):
        # Called with the relay lock held.
        if self._relay._closed:
            raise HandoffError('closed')
        if self._superseded:
            raise HandoffError('superseded')

    def _check_io(self):
        # Called with the relay lock held.
        self._check_current()
        if self._relay._child.poll() is not None:
            raise HandoffError('child_exited')
        if self._relay._confirmed < self.catchup_end:
            raise HandoffError('pending_replay')

    def read(self, max_bytes=4096, *, timeout=2):
        """(kind, start, end, data): 'data', 'gap' or 'eof' at the read position."""
        if type(max_bytes) is not int or not 1 <= max_bytes <= 4096:
            raise ValueError('max_bytes must be an integer between 1 and 4096')
        _relay_timeout(timeout)
        relay = self._relay
        deadline = time.monotonic() + timeout
        with relay._cond:
            while True:
                self._check_current()
                retained_from, captured_end = relay._bounds()
                if self._read_pos < retained_from:
                    start, self._read_pos = self._read_pos, retained_from
                    return ('gap', start, retained_from, b'')
                if self._read_pos < captured_end:
                    count = min(max_bytes, captured_end - self._read_pos)
                    data = relay._copy_out(self._read_pos, count)
                    start = self._read_pos
                    self._read_pos += count
                    return ('data', start, self._read_pos, data)
                if relay._capture_done:
                    return ('eof', captured_end, captured_end, b'')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('terminal output timed out')
                relay._cond.wait(remaining)

    def confirm(self, offset):
        """Mark output up to offset as handled; it is never replayed again."""
        if type(offset) is not int:
            raise ValueError('offset must be an integer byte position')
        relay = self._relay
        with relay._cond:
            self._check_current()
            if offset < relay._confirmed or offset > self._read_pos:
                raise ValueError('offset must not go backwards or past the read position')
            relay._confirmed = offset

    def resize(self, rows, columns):
        size = TerminalSession._size(rows, columns)
        relay = self._relay
        with relay._cond:
            self._check_io()
            ioctl(relay._master, termios.TIOCSWINSZ, size)

    def write(self, data, *, timeout=2):
        """Deliver input to the PTY; returns the byte count delivered."""
        try:
            view = memoryview(data).cast('B')
        except TypeError:
            raise ValueError('data must be a bytes-like object') from None
        if not 1 <= len(view) <= TerminalRelay.MAX_INPUT:
            raise ValueError('data must hold between 1 byte and 1 MiB')
        _relay_timeout(timeout)
        relay = self._relay
        master = relay._master
        deadline = time.monotonic() + timeout
        written = 0
        while written < len(view):
            with relay._cond:
                try:
                    self._check_io()
                except HandoffError as error:
                    error.written = written
                    raise
                try:
                    written += os.write(master, view[written:])
                    continue
                except BlockingIOError:
                    pass
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HandoffError('input_timeout', written)
            select.select([], [master], [], min(remaining, 0.05))
        return written


def _batch_timeout(timeout):
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 <= timeout <= 30:
        raise ValueError('timeout must be a finite number of seconds between 0 and 30')
    return timeout


def _group_pids(pgid):
    """Non-zombie processes currently in process group `pgid` (Linux /proc)."""
    found = set()
    try:
        entries = os.listdir('/proc')
    except OSError:
        return found
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open(f'/proc/{name}/stat', 'rb') as stat_file:
                line = stat_file.read()
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            continue
        # "<pid> (<comm>) <state> <ppid> <pgrp> ..."; comm may hold spaces.
        rparen = line.rfind(b')')
        if rparen < 0:
            continue
        rest = line[rparen + 2:].split()
        if len(rest) < 3:
            continue
        if rest[0] == b'Z':  # zombie: already exiting, cannot touch the device
            continue
        try:
            group = int(rest[2])
        except ValueError:
            continue
        if group == pgid:
            found.add(int(name))
    return found


def _kill_group(pgid, sig):
    """Best-effort signal to every surviving member of a process group."""
    for pid in _group_pids(pgid):
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:
            pass


def _read_available(fd):
    """Drain one readable PTY into chunks; True on EOF/terminal hang-up."""
    chunks = []
    eof = False
    while True:
        try:
            data = os.read(fd, 65536)
        except BlockingIOError:
            break
        except OSError as error:
            if error.errno == errno.EIO:
                eof = True
            break
        if not data:
            eof = True
            break
        chunks.append(data)
    return b''.join(chunks), eof


class DiagnosticJob:
    """Handle for one job owned by a :class:`DiagnosticBatch`."""

    QUEUED = 'queued'
    RUNNING = 'running'
    FINISHED = 'finished'

    def __init__(self, batch, job_id, target, command, rows, columns):
        self._batch = batch
        self.job_id = job_id
        self.target = target
        self._command = command
        self._rows = rows
        self._columns = columns
        self._cond = threading.Condition()
        self._state = self.QUEUED
        self._cancel_requested = False
        self._cancel_accepted = False
        self._result = None
        # Only touched by the job's own monitor thread.
        self._master = None
        self._slave = None
        self._child = None
        self._pgid = None
        self._ring = None
        self._captured_end = 0

    def state(self):
        with self._cond:
            return self._state

    def wait(self, *, timeout=2):
        """Return the immutable final result dict, or raise TimeoutError."""
        _batch_timeout(timeout)
        with self._cond:
            if self._result is None:
                self._cond.wait(timeout)
            if self._result is None:
                raise TimeoutError(f'job {self.job_id!r} has no final result yet')
            return dict(self._result)

    def cancel(self):
        """Accept the first cancellation of an unfinished job; else False."""
        batch = self._batch
        with batch._cond:
            if batch._closed:
                return False
            with self._cond:
                if self._state == self.FINISHED or self._cancel_requested:
                    return False
                self._cancel_requested = True
                self._cancel_accepted = True
                if self._state == self.QUEUED:
                    self._publish_locked('cancelled', None)
                queued = self._state == self.QUEUED
            if queued:
                batch._cond.notify_all()
        return True

    # Lifecycle machinery below is driven by batch background threads.

    def _publish_locked(self, outcome, exit_code):
        # Called with self._cond held.
        output, dropped = b'', 0
        if self._ring is not None:
            limit = len(self._ring)
            count = min(limit, self._captured_end)
            output = self._tail(count)
            dropped = self._captured_end - count
        self._result = {
            'outcome': outcome,
            'exit_code': exit_code,
            'output': output,
            'dropped_bytes': dropped,
        }
        self._state = self.FINISHED
        self._cond.notify_all()

    def _tail(self, count):
        # Called with self._cond held; ring layout matches TerminalRelay.
        if count == 0:
            return b''
        start = self._captured_end - count
        capacity = len(self._ring)
        pos = start % capacity
        first = min(count, capacity - pos)
        data = bytes(self._ring[pos:pos + first])
        if first < count:
            data += bytes(self._ring[:count - first])
        return data

    def _append(self, view):
        # Called with self._cond held.
        capacity = len(self._ring)
        total = len(view)
        if total > capacity:
            view = view[total - capacity:]
        count = len(view)
        end = self._captured_end + total
        pos = (end - count) % capacity
        first = min(count, capacity - pos)
        self._ring[pos:pos + first] = view[:first]
        if first < count:
            self._ring[:count - first] = view[first:]
        self._captured_end = end

    def _start(self):
        """Spawn the root command in its own session/process group.

        Returns True when the command started, False for a reported
        start failure (the job slot is released either way).
        """
        batch = self._batch
        with self._cond:
            if self._state == self.FINISHED:
                # Cancelled while queued, between scheduling and spawn.
                return False
        size = TerminalSession._size(self._rows, self._columns)
        master, slave = pty.openpty()
        try:
            tty.setraw(slave)
            ioctl(slave, termios.TIOCSWINSZ, size)
            os.set_blocking(master, False)
            try:
                child = subprocess.Popen(
                    self._command,
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    close_fds=True,
                    start_new_session=True,
                )
            except (OSError, ValueError, subprocess.SubprocessError):
                child = None
        except OSError:
            child = None
        if child is None:
            try:
                os.close(master)
            except OSError:
                pass
            try:
                os.close(slave)
            except OSError:
                pass
            with self._cond:
                self._ring = bytearray(batch._output_limit)
                self._state = self.RUNNING
                self._publish_locked('start_failed', None)
            return False
        self._master = master
        self._slave = slave
        self._child = child
        self._pgid = child.pid  # session leader: its PID is the process group ID
        self._ring = bytearray(batch._output_limit)
        with self._cond:
            self._state = self.RUNNING
            if self._cancel_requested:
                self._cancel_accepted = True
        threading.Thread(
            target=self._monitor, name=f'DiagnosticJob.{self.job_id}', daemon=True).start()
        return True

    def _monitor(self):
        batch = self._batch
        master = self._master
        pgid = self._pgid
        root_seen_exit = False
        allowed = None          # frozen auxiliary PID set once the root exits
        try:
            while True:
                try:
                    with self._cond:
                        cancelled = self._cancel_requested
                    data, _hung_up = _read_available(master)
                    if data:
                        with self._cond:
                            self._append(memoryview(data))
                    if not root_seen_exit and self._child.poll() is not None:
                        root_seen_exit = True
                        # Only helpers already running may remain; freeze the
                        # set and forbid any process spawned afterwards.
                        allowed = _group_pids(pgid)
                    if root_seen_exit:
                        current = _group_pids(pgid)
                        if not cancelled:
                            for pid in current - allowed:
                                try:
                                    os.kill(pid, signal.SIGKILL)
                                except ProcessLookupError:
                                    pass
                        alive = current
                    else:
                        alive = _group_pids(pgid)
                    if cancelled and alive:
                        self._terminate_group(pgid)
                        alive = _group_pids(pgid)
                    # Final only when every group member stopped and the PTY's
                    # readable tail has been taken. An empty group means the
                    # device is already released; we do not need to wait for
                    # PTY hang-up (our own slave keeps the line open). A short
                    # settle window catches a helper's last write landing in
                    # the kernel PTY buffer as the group goes empty.
                    if not alive:
                        self._drain_tail(master, settle=0.1)
                        self._finalize()
                        return
                    if not data:
                        select.select([master], [], [], 0.1)
                except Exception:
                    # Never strand a slot without a published result: kill
                    # whatever remains and finalize on the next iteration.
                    _kill_group(pgid, signal.SIGKILL)
                    if not _group_pids(pgid):
                        self._finalize()
                        return
        finally:
            with batch._cond:
                if batch._active.pop(self.target, None) is not None:
                    batch._active_count -= 1
                batch._cond.notify_all()

    def _terminate_group(self, pgid):
        """SIGTERM with a grace period, then SIGKILL; reap the direct child.

        SIGKILL cannot be caught, so the post-kill wait only needs to cover
        the short kernel/reaper delay; keeping it tight preserves the
        three-second cancel guarantee even under scheduler contention.
        """
        _kill_group(pgid, signal.SIGTERM)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            time.sleep(0.05)
            if not _group_pids(pgid):
                break
        _kill_group(pgid, signal.SIGKILL)
        # Reap the direct child without blocking (it is already SIGKILLed).
        for _ in range(5):
            if self._child.poll() is not None:
                try:
                    self._child.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    pass
                break
            time.sleep(0.02)
        # Zombies are excluded by _group_pids and reaped by init; a short
        # poll is enough to observe the group going empty.
        deadline = time.monotonic() + 0.3
        while time.monotonic() < deadline:
            if not _group_pids(pgid):
                break
            time.sleep(0.02)

    def _drain_tail(self, fd, settle=0.0):
        """Take every byte currently readable from the PTY.

        With `settle` > 0, one extra bounded wait absorbs a last write that
        lands in the kernel buffer in the same instant the group goes empty.
        """
        waited = False
        while True:
            data, hung_up = _read_available(fd)
            if data:
                with self._cond:
                    self._append(memoryview(data))
            if hung_up:
                return
            if not data:
                if not waited and settle > 0:
                    waited = True
                    ready, _, _ = select.select([fd], [], [], settle)
                    if ready:
                        continue
                return

    def _finalize(self):
        self._drain_tail(self._master)
        os.close(self._master)
        self._master = None
        if self._slave is not None:
            os.close(self._slave)
            self._slave = None
        if self._child.poll() is None:
            self._child.wait()
        exit_code = self._child.returncode
        with self._cond:
            outcome = 'cancelled' if self._cancel_accepted else 'exited'
            self._publish_locked(outcome, exit_code)


class DiagnosticBatch:
    """Run trusted local diagnostic commands with bounded PTY/device slots.

    Each job gets a real raw-mode PTY and a private session/process group.
    Descendants may keep the device busy after the root command exits; the
    device and the global slot are released only once every process of the
    job has stopped, the PTY tail has been drained and the descriptors are
    closed. At most `max_active` jobs run at once, and each `target` is
    exclusive: jobs on the same target run strictly in submission order.
    """

    MAX_JOBS = 64
    MAX_ACTIVE = 8
    MAX_ARGV = 32
    MAX_ARG_BYTES = 4096

    def __init__(self, *, max_active, output_limit):
        if type(max_active) is not int or not 1 <= max_active <= self.MAX_ACTIVE:
            raise ValueError('max_active must be an integer between 1 and 8')
        if type(output_limit) is not int or not 1 <= output_limit <= 65536:
            raise ValueError('output_limit must be an integer between 1 and 65536')
        self._max_active = max_active
        self._output_limit = output_limit
        self._cond = threading.Condition()
        self._jobs = []
        self._by_id = set()
        self._active = {}          # target -> DiagnosticJob holding the device
        self._active_count = 0
        self._closed = False
        self._scheduler = threading.Thread(
            target=self._schedule, name='DiagnosticBatch.scheduler', daemon=True)
        self._scheduler.start()

    @staticmethod
    def _validate_label(value, name):
        if type(value) is not str or not 1 <= len(value) <= 64:
            raise ValueError(f'{name} must be a string of 1 to 64 characters')

    def _validate_command(self, command):
        if not isinstance(command, (list, tuple)) or not 1 <= len(command) <= self.MAX_ARGV:
            raise ValueError('command must be an argv of 1 to 32 non-empty strings')
        for arg in command:
            if type(arg) is not str or not arg or len(arg) > self.MAX_ARG_BYTES or '\x00' in arg:
                raise ValueError(
                    'each argv item must be a non-empty string of at most '
                    '4096 characters without NUL')
        return list(command)

    def submit(self, job_id, target, command, *, rows=24, columns=80):
        """Validate and enqueue a job; returns its handle immediately."""
        self._validate_label(job_id, 'job_id')
        self._validate_label(target, 'target')
        argv = self._validate_command(command)
        TerminalSession._size(rows, columns)  # raises ValueError for bad sizes
        with self._cond:
            if self._closed:
                raise ValueError('batch is closed')
            if len(self._jobs) >= self.MAX_JOBS:
                raise ValueError('batch capacity of 64 jobs is exhausted')
            if job_id in self._by_id:
                raise ValueError(f'job_id {job_id!r} is already used in this batch')
            job = DiagnosticJob(self, job_id, target, list(argv), rows, columns)
            self._jobs.append(job)
            self._by_id.add(job_id)
            self._cond.notify_all()
        return job

    def _schedule(self):
        while True:
            starts = []
            with self._cond:
                while not self._closed:
                    # Walk submission order. A target that is busy (its head
                    # already holds the device) is skipped wholesale, so a
                    # blocked head never blocks another target's free slot,
                    # while each free target contributes at most its head.
                    candidates = []
                    free_targets = set()
                    for job in self._jobs:
                        if job.state() != DiagnosticJob.QUEUED:
                            continue
                        if job.target in self._active:
                            continue  # device held by an earlier job
                        if job.target not in free_targets:
                            free_targets.add(job.target)
                            candidates.append(job)
                    room = self._max_active - self._active_count
                    if not candidates or room <= 0:
                        break
                    starts = candidates[:room]
                    self._active_count += len(starts)
                    for job in starts:
                        self._active[job.target] = job
                    break
                if self._closed:
                    return
                if not starts:
                    self._cond.wait(timeout=0.2)
                    continue
            for job in starts:
                try:
                    started = job._start()
                except BaseException:
                    with self._cond:
                        self._active.pop(job.target, None)
                        self._active_count -= 1
                        self._cond.notify_all()
                    raise
                if not started:
                    with self._cond:
                        self._active.pop(job.target, None)
                        self._active_count -= 1
                        self._cond.notify_all()

    def close(self):
        """Cancel every unfinished job and wait for full teardown. Idempotent."""
        with self._cond:
            if self._closed:
                return
            self._closed = True
            pending = [
                job for job in self._jobs
                if job.state() != DiagnosticJob.FINISHED
            ]
            for job in pending:
                with job._cond:
                    if job._state == DiagnosticJob.QUEUED:
                        job._cancel_requested = True
                        job._cancel_accepted = True
                        job._publish_locked('cancelled', None)
                    else:
                        job._cancel_requested = True
                        job._cancel_accepted = True
            self._cond.notify_all()
        for job in pending:
            with job._cond:
                unfinished = job._state != DiagnosticJob.FINISHED
            if unfinished:
                job.wait(timeout=30)
        self._scheduler.join(timeout=5)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
