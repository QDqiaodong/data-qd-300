"""Attach a local interactive child to a POSIX pseudoterminal."""
import errno
import json
import math
import os
import pty
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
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

    def __init__(self, batch, job_id, target, command, rows, columns,
                 pass_fds=(), env_extra=None):
        self._batch = batch
        self.job_id = job_id
        self.target = target
        self._command = command
        self._rows = rows
        self._columns = columns
        # Extra descriptors kept open across the exec (e.g. the diagnostic
        # evidence pipe write end) and environment additions for the child.
        self._pass_fds = tuple(pass_fds)
        self._env_extra = dict(env_extra or {})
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
        # Optional independent report channel (crosscheck primary/witness).
        # A _ReportCapture owns the read end; the child gets the write end.
        self._report = None
        self._report_read_fd = None
        self._report_write_fd = None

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
        child_env = None
        # _CrosscheckPhase.attach_report already registers the report write
        # end in _pass_fds, so pass it through exactly once.
        extra_pass = list(self._pass_fds)
        try:
            tty.setraw(slave)
            ioctl(slave, termios.TIOCSWINSZ, size)
            os.set_blocking(master, False)
            if self._env_extra or self._report_write_fd is not None:
                child_env = dict(os.environ)
                child_env.update(self._env_extra)
            try:
                child = subprocess.Popen(
                    self._command,
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    close_fds=True,
                    start_new_session=True,
                    pass_fds=tuple(extra_pass),
                    env=child_env,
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
        if self._report_read_fd is not None:
            # The child owns its own write end; close the parent's copy.
            os.close(self._report_write_fd)
            self._report_write_fd = None
            os.set_blocking(self._report_read_fd, False)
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
        report_fd = self._report_read_fd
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
                    if report_fd is not None:
                        self._pump_report(report_fd)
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
                        if report_fd is not None:
                            self._pump_report(report_fd)
                        self._finalize()
                        return
                    if not data:
                        watch = [master] if report_fd is None else [master, report_fd]
                        select.select(watch, [], [], 0.1)
                except Exception:
                    # Never strand a slot without a published result: kill
                    # whatever remains and finalize on the next iteration.
                    _kill_group(pgid, signal.SIGKILL)
                    if not _group_pids(pgid):
                        self._finalize()
                        return
        finally:
            self._release_slot()

    def _release_slot(self):
        """Give back the global PTY slot and, for plain jobs, the device."""
        batch = self._batch
        with batch._cond:
            if batch._active.pop(self.target, None) is not None:
                batch._active_count -= 1
            # A plain job owns its device for exactly its one running stage.
            batch._devices.pop(self.target, None)
            batch._cond.notify_all()

    def _pump_report(self, fd):
        """Move every byte currently readable on the report channel to disk."""
        capture = self._report
        while True:
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                return
            except OSError:
                # A read failure invalidates the report. The process and its
                # PTY result are still finalized by the normal machinery.
                capture.note_read_error()
                return
            if not chunk:
                # The last writer closed: the report channel has ended.
                capture.mark_eof()
                return
            capture.ingest(chunk)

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
        if self._report_read_fd is not None:
            # One last sweep; if the writer never closed the channel, EOF has
            # not been seen and the capture stays invalid (truncated report).
            self._pump_report(self._report_read_fd)
            os.close(self._report_read_fd)
            self._report_read_fd = None
        if self._child.poll() is None:
            self._child.wait()
        exit_code = self._child.returncode
        with self._cond:
            outcome = 'cancelled' if self._cancel_accepted else 'exited'
            self._publish_locked(outcome, exit_code)


class _ReportCapture:
    """Stream one 5-byte-record diagnostic report off a pipe onto scratch.

    The raw bytes are written straight to a scratch file so a maximum-size
    report (524,288 records) never has to live in the Python heap. Validation
    needs only two channel-sized bytearrays (one status byte per address and
    one "seen" marker); bytes that are already known to make the report
    invalid are no longer parsed or stored.
    """

    __slots__ = ('_channels', '_file', '_path', '_seen', '_statuses',
                 '_carry', '_total', '_eof', '_read_failed',
                 '_oversized', '_bad_status', '_out_of_range', '_duplicate')

    def __init__(self, channels, path):
        self._channels = channels
        # Binary buffered writer keeps large reports cheap while the monitor
        # thread still flushes each chunk promptly enough to bound pipe data.
        self._file = open(path, 'wb', buffering=1 << 16)
        self._path = path
        self._seen = bytearray(channels)
        self._statuses = bytearray(channels)
        self._carry = b''
        self._total = 0
        self._eof = False
        self._read_failed = False
        self._oversized = False
        self._bad_status = False
        self._out_of_range = False
        self._duplicate = False

    @property
    def path(self):
        return self._path

    def note_read_error(self):
        self._read_failed = True

    def mark_eof(self):
        self._eof = True

    def ingest(self, chunk):
        # Called only from the owning monitor thread.
        if self._read_failed:
            return
        if self._total < self._channels * 5:
            room = self._channels * 5 - self._total
            self._file.write(chunk[:room])
            if len(chunk) > room:
                self._oversized = True
        else:
            self._oversized = True
        self._total += len(chunk)
        # Stop parsing as soon as validity is already settled negatively:
        # continuing would just burn CPU on an already-condemned report.
        if (self._oversized or self._bad_status or self._out_of_range
                or self._duplicate):
            return
        data = self._carry + chunk
        usable = len(data) - len(data) % 5
        tail = data[usable:]
        for offset in range(0, usable, 5):
            record = data[offset:offset + 5]
            address = int.from_bytes(record[:4], 'little')
            status = record[4]
            if address >= self._channels:
                self._out_of_range = True
                return
            if status not in (0, 1):
                self._bad_status = True
                return
            if self._seen[address]:
                self._duplicate = True
                return
            self._seen[address] = 1
            self._statuses[address] = status
        self._carry = bytes(tail)

    def finish(self):
        """Close the scratch file and return (valid, reason, statuses)."""
        if self._file is not None:
            try:
                self._file.flush()
                self._file.close()
            finally:
                self._file = None
        reason = None
        if self._read_failed:
            reason = 'read_failed'
        elif not self._eof:
            reason = 'truncated'
        elif self._oversized or self._total > self._channels * 5:
            reason = 'extra_data'
        elif self._total != self._channels * 5 or self._carry:
            reason = 'truncated'
        elif self._out_of_range:
            reason = 'out_of_range'
        elif self._bad_status:
            reason = 'bad_status'
        elif self._duplicate:
            reason = 'duplicate'
        elif self._seen.count(0):
            reason = 'missing_address'
        valid = reason is None
        return valid, reason, self._statuses if valid else None

    def close_file(self):
        if self._file is not None:
            try:
                self._file.close()
            finally:
                self._file = None


class _CrosscheckPhase(DiagnosticJob):
    """One primary/witness/verify stage of a crosscheck.

    Releasing the global PTY slot at the end of a stage must not release the
    device: the owning :class:`CrosscheckJob` keeps its long-lived
    ``batch._devices[target]`` reservation for the whole crosscheck and only
    gives the device back at the very end. A phase therefore returns the slot
    counter and clears its running-stage marker, but never touches
    ``_devices``.
    """

    def __init__(self, crosscheck, label, command, report=None):
        super().__init__(crosscheck._batch, f'{crosscheck.job_id}:{label}',
                         crosscheck.target, list(command),
                         crosscheck._rows, crosscheck._columns)
        self._crosscheck = crosscheck
        self._label = label
        self._report = report
        self._report_read_fd = None
        self._report_write_fd = None

    def attach_report(self):
        read_fd, write_fd = os.pipe()
        self._report_read_fd = read_fd
        self._report_write_fd = write_fd
        self._env_extra['DIAGNOSTIC_SAMPLE_FD'] = str(write_fd)
        self._pass_fds = (write_fd,)

    def _start(self):
        if self._report is not None and self._report_read_fd is None:
            self.attach_report()
        try:
            started = super()._start()
        except BaseException:
            self._close_report_fds()
            if self._report is not None:
                self._report.close_file()
            raise
        if not started:
            # No monitor thread exists for a start failure; release this
            # stage's slot ourselves and keep the device with the crosscheck.
            self._close_report_fds()
            if self._report is not None:
                self._report.close_file()
            self._release_slot()
        return started

    def _close_report_fds(self):
        for attr in ('_report_write_fd', '_report_read_fd'):
            fd = getattr(self, attr)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, None)

    def _release_slot(self):
        batch = self._batch
        with batch._cond:
            # Return the PTY slot and clear the running-stage marker, but only
            # if it still names this crosscheck. The long-lived device
            # reservation in batch._devices is intentionally untouched.
            if batch._active.get(self.target) is self._crosscheck:
                batch._active.pop(self.target, None)
            batch._active_count -= 1
            batch._cond.notify_all()


class CrosscheckJob(DiagnosticJob):
    """Handle for a three-stage primary/witness/verify crosscheck."""

    MAX_CHANNELS = 1 << 19           # 524,288
    _STORAGE_CAP = 6 * 1024 * 1024   # 6 MiB of on-disk report data

    def __init__(self, batch, job_id, target, channels, primary, witness,
                 verify, scratch_dir, rows, columns):
        super().__init__(batch, job_id, target, primary, rows, columns)
        self._channels = channels
        self._primary_argv = list(primary)
        self._witness_argv = list(witness)
        self._verify_argv = list(verify)
        self._scratch_dir = scratch_dir
        self._driver_cond = threading.Condition()
        self._wants_slot = False     # checked by the scheduler under batch._cond
        self._slot_granted = False
        self._slot_held = False
        self._current_phase = None
        self._work_dir = None
        self._scratch_files = []
        # Set only after every scratch file and the work directory are gone,
        # so a published result is never readable while temp data still exists.
        self._cleanup_done = threading.Event()
        threading.Thread(target=self._run,
                         name=f'CrosscheckJob.{job_id}', daemon=True).start()

    # -- handle API -----------------------------------------------------

    def wait(self, *, timeout=2):
        """Return an immutable deep copy of the crosscheck result dict."""
        _batch_timeout(timeout)
        deadline = time.monotonic() + timeout
        with self._cond:
            if self._result is None:
                self._cond.wait(timeout)
            if self._result is None:
                raise TimeoutError(f'job {self.job_id!r} has no final result yet')
            result = dict(self._result)
            for stage in ('primary', 'witness', 'verify'):
                if result[stage] is not None:
                    result[stage] = dict(result[stage])
        # Block until the driver's scratch cleanup has actually finished, so
        # a returned result never coexists with leftover temporary data.
        remaining = max(0.0, deadline - time.monotonic())
        if not self._cleanup_done.wait(timeout=remaining):
            raise TimeoutError(f'job {self.job_id!r} cleanup has not finished')
        return result

    def cancel(self):
        """Accept the first cancellation of an unfinished crosscheck."""
        batch = self._batch
        with batch._cond:
            if batch._closed:
                return False
            with self._cond:
                if self._state == self.FINISHED or self._cancel_requested:
                    return False
                self._cancel_requested = True
                self._cancel_accepted = True
                queued = self._state == self.QUEUED
                if queued:
                    self._publish_result('cancelled', None, None,
                                         None, None, None)
                phase = self._current_phase
            if phase is not None:
                # Propagate into the running stage; its group teardown drives
                # the driver. The stage keeps its real process/PTY result.
                phase.cancel()
            with self._driver_cond:
                self._driver_cond.notify_all()
            if queued:
                # A queued cancellation may already hold a granted slot.
                self._release_granted_slot()
                batch._cond.notify_all()
        return True

    # -- driver thread --------------------------------------------------

    def _run(self):
        try:
            self._work_dir = tempfile.mkdtemp(prefix=f'{self.job_id}-',
                                              dir=self._scratch_dir)
            self._drive()
        except BaseException:
            # Never strand a device or publish twice.
            with self._cond:
                if self._result is None:
                    self._publish_result('indeterminate', 'primary_failed',
                                         None, None, None, None)
        finally:
            for path in list(self._scratch_files):
                try:
                    os.unlink(path)
                except OSError:
                    pass
            if self._work_dir is not None:
                shutil.rmtree(self._work_dir, ignore_errors=True)
            self._release_device()
            self._cleanup_done.set()

    def _release_device(self):
        batch = self._batch
        with batch._cond:
            # Release the crosscheck's long-lived device reservation. The
            # last PTY slot was already returned by the stage's
            # _release_slot, so this never moves the slot counter itself.
            batch._devices.pop(self.target, None)
            # Only a still-outstanding grant needs a counter release here.
            # _acquire_slot returns a grant itself when a cancellation races,
            # at which point _slot_granted is already False.
            if self._slot_granted and not self._slot_held:
                self._slot_granted = False
                self._wants_slot = False
                batch._active_count -= 1
            batch._cond.notify_all()

    def _acquire_slot(self):
        """Compete for a PTY slot at this crosscheck's submission position."""
        batch = self._batch
        with self._driver_cond:
            if self._cancel_requested:
                return False
        with batch._cond:
            self._wants_slot = True
            batch._cond.notify_all()
            while not self._slot_granted:
                if self._cancel_requested or batch._closed:
                    self._wants_slot = False
                    return False
                batch._cond.wait(timeout=0.2)
            # A cancellation can land in the same instant the scheduler
            # granted the slot: hand it back untouched and start nothing.
            self._wants_slot = False
            self._slot_granted = False
            if self._cancel_requested or batch._closed:
                batch._active_count -= 1
                return False
            self._slot_held = True
        return True

    def _release_granted_slot(self):
        # Called with batch._cond held. Idempotent: the driver's final
        # teardown may also observe the granted-but-unstarted slot.
        if self._slot_granted and not self._slot_held:
            self._slot_granted = False
            self._wants_slot = False
            self._batch._active_count -= 1

    def _make_capture(self, label):
        path = os.path.join(self._work_dir, f'{label}.report')
        self._scratch_files.append(path)
        return _ReportCapture(self._channels, path)

    def _drive(self):
        if self._cancel_requested:
            with self._cond:
                self._publish_result('cancelled', None, None, None, None, None)
            return
        capture = self._make_capture('primary')
        primary = _CrosscheckPhase(self, 'primary', self._primary_argv, capture)
        if not self._acquire_slot():
            with self._cond:
                self._publish_result('cancelled', None, None, None, None, None)
            return
        self._run_phase(primary)
        primary_result, primary_valid, primary_reason, primary_statuses = (
            self._finish_stage(primary, capture))
        if primary_result is None or self._cancel_requested:
            self._publish_cancelled(primary_result, None, None)
            return
        if not primary_valid:
            reason = f'primary_{self._invalid_reason(primary_result, primary_reason)}'
            with self._cond:
                self._publish_result('indeterminate', reason, None,
                                     primary_result, None, None)
            return

        capture = self._make_capture('witness')
        witness = _CrosscheckPhase(self, 'witness', self._witness_argv, capture)
        if not self._acquire_slot():
            with self._cond:
                self._publish_result('cancelled', None, None,
                                     primary_result, None, None)
            return
        self._run_phase(witness)
        witness_result, witness_valid, witness_reason, witness_statuses = (
            self._finish_stage(witness, capture))
        if witness_result is None or self._cancel_requested:
            self._publish_cancelled(primary_result, witness_result, None)
            return
        if not witness_valid:
            reason = f'witness_{self._invalid_reason(witness_result, witness_reason)}'
            with self._cond:
                self._publish_result('indeterminate', reason, None,
                                     primary_result, witness_result, None)
            return

        # In-process comparison of the two complete, valid reports.
        mismatch = self._first_mismatch(primary_statuses, witness_statuses)
        if mismatch is None:
            with self._cond:
                self._publish_result('match', None, None,
                                     primary_result, witness_result, None)
            return

        verify = _CrosscheckPhase(self, 'verify', self._verify_argv)
        verify._env_extra['DIAGNOSTIC_MISMATCH_CHANNEL'] = str(mismatch)
        if not self._acquire_slot():
            # A cancellation before the verify ever starts: cancelled results
            # always publish channel=None, while finished stages stay real.
            with self._cond:
                self._publish_result('cancelled', None, None,
                                     primary_result, witness_result, None)
            return
        self._run_phase(verify)
        verify_result = self._await_phase(verify)
        if self._cancel_requested or verify_result is None:
            self._publish_cancelled(primary_result, witness_result,
                                    verify_result)
            return
        reason = None if (verify_result['outcome'] == 'exited'
                          and verify_result['exit_code'] == 0) else 'verify_failed'
        with self._cond:
            # The proven mismatch and the verify stage's real result are both
            # retained even when the verify itself failed.
            self._publish_result('mismatch', reason, mismatch,
                                 primary_result, witness_result, verify_result)

    @staticmethod
    def _invalid_reason(stage_result, report_reason):
        """Distinguish a failed stage from a stage whose report was invalid."""
        if stage_result['outcome'] == 'start_failed' or (
                stage_result['outcome'] == 'exited'
                and stage_result['exit_code'] != 0):
            return 'failed'
        return 'invalid'

    def _finish_stage(self, phase, capture):
        """Wait for the stage, close its capture; (result, valid, reason, statuses)."""
        result = self._await_phase(phase)
        valid, reason, statuses = capture.finish()
        succeeded = (result['outcome'] == 'exited'
                     and result['exit_code'] == 0 and not self._cancel_accepted)
        return result, valid and succeeded, reason, statuses

    def _await_phase(self, phase):
        """Wait for a stage without bounding its real runtime."""
        while True:
            try:
                return phase.wait(timeout=30)
            except TimeoutError:
                continue

    @staticmethod
    def _first_mismatch(primary_statuses, witness_statuses):
        for address in range(len(primary_statuses)):
            if primary_statuses[address] != witness_statuses[address]:
                return address
        return None

    def _run_phase(self, phase):
        # _acquire_slot already hands the slot back without starting when a
        # cancellation raced the grant; reaching here means the stage runs.
        with self._cond:
            self._state = self.RUNNING
            self._current_phase = phase
        started = phase._start()
        if not started:
            # start_failed: its result is already published and the slot was
            # released inside _CrosscheckPhase._start.
            self._slot_held = False
        else:
            self._await_phase(phase)
            self._slot_held = False

    def _publish_cancelled(self, primary, witness, verify, channel=None):
        with self._cond:
            self._publish_result('cancelled', None, channel,
                                 primary, witness, verify)

    def _publish_result(self, verdict, reason, channel,
                        primary, witness, verify):
        # Called with self._cond held.
        self._result = {
            'verdict': verdict,
            'reason': reason,
            'channel': channel,
            'primary': primary,
            'witness': witness,
            'verify': verify,
        }
        self._state = self.FINISHED
        self._cond.notify_all()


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
        # target -> the job currently allowed to touch that device. A running
        # plain job owns its device; a crosscheck reserves its device for the
        # whole check, including the gaps between its PTY stages.
        self._devices = {}
        self._active = {}          # target -> DiagnosticJob holding a PTY slot
        self._active_count = 0
        self._closed = False
        self._scheduler = threading.Thread(
            target=self._schedule, name='DiagnosticBatch.scheduler', daemon=True)
        self._scheduler.start()

    @staticmethod
    def _validate_label(value, name):
        if type(value) is not str or not 1 <= len(value) <= 64:
            raise ValueError(f'{name} must be a string of 1 to 64 characters')

    @staticmethod
    def _validate_command(command):
        if not isinstance(command, (list, tuple)) or not 1 <= len(command) <= DiagnosticBatch.MAX_ARGV:
            raise ValueError('command must be an argv of 1 to 32 non-empty strings')
        for arg in command:
            if (type(arg) is not str or not arg
                    or len(arg) > DiagnosticBatch.MAX_ARG_BYTES or '\x00' in arg):
                raise ValueError(
                    'each argv item must be a non-empty string of at most '
                    '4096 characters without NUL')
        return list(command)

    def submit(self, job_id, target, command, *, rows=24, columns=80):
        """Validate and enqueue a job; returns its handle immediately."""
        self._validate_label(job_id, 'job_id')
        self._validate_label(target, 'target')
        argv = DiagnosticBatch._validate_command(command)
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

    def submit_crosscheck(self, job_id, target, channels, primary, witness,
                          verify, *, scratch_dir, rows=24, columns=80):
        """Validate and enqueue a three-stage crosscheck; returns its handle."""
        self._validate_label(job_id, 'job_id')
        self._validate_label(target, 'target')
        if type(channels) is not int or not 1 <= channels <= CrosscheckJob.MAX_CHANNELS:
            raise ValueError('channels must be an integer between 1 and 524288')
        primary_argv = DiagnosticBatch._validate_command(primary)
        witness_argv = DiagnosticBatch._validate_command(witness)
        verify_argv = DiagnosticBatch._validate_command(verify)
        TerminalSession._size(rows, columns)  # raises ValueError for bad sizes
        if not isinstance(scratch_dir, (str, os.PathLike)):
            raise ValueError('scratch_dir must be a string or os.PathLike')
        scratch_path = os.fspath(scratch_dir)
        if not os.path.isdir(scratch_path):
            raise ValueError('scratch_dir must name an existing local directory')
        with self._cond:
            if self._closed:
                raise ValueError('batch is closed')
            if len(self._jobs) >= self.MAX_JOBS:
                raise ValueError('batch capacity of 64 jobs is exhausted')
            if job_id in self._by_id:
                raise ValueError(f'job_id {job_id!r} is already used in this batch')
            job = CrosscheckJob(self, job_id, target, channels,
                                primary_argv, witness_argv, verify_argv,
                                scratch_path, rows, columns)
            self._jobs.append(job)
            self._by_id.add(job_id)
            # Reserve the device immediately: a crosscheck owns it from
            # submission until final teardown, so there is never a window in
            # which a later same-target job can start early. The reservation
            # itself consumes no PTY slot; same-target jobs still queue behind
            # it in submission order and run once teardown releases the device.
            self._devices[target] = job
            self._cond.notify_all()
        return job

    def _schedule(self):
        while True:
            starts = []
            with self._cond:
                while not self._closed:
                    # Walk submission order. Device exclusivity comes from
                    # _devices (a plain job while it runs, a crosscheck for its
                    # whole lifetime, including inter-stage gaps). Global PTY
                    # capacity comes from _active_count, which counts exactly
                    # the currently running stages, not the device reservations.
                    candidates = []
                    free_targets = set()
                    for job in self._jobs:
                        if isinstance(job, CrosscheckJob):
                            if not job._wants_slot:
                                continue
                            # Its own reservation guarantees nobody else holds
                            # the device; only contend for a free PTY slot.
                            candidates.append(job)
                            continue
                        if job.state() != DiagnosticJob.QUEUED:
                            continue
                        # A crosscheck between stages still reserves the
                        # device, so a later same-target job cannot pass it.
                        if self._devices.get(job.target) is not None:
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
                        if isinstance(job, CrosscheckJob):
                            # Mark a PTY slot as in use; the device reservation
                            # already belongs to the crosscheck. Clear the
                            # request atomically here so another scheduler pass
                            # cannot grant the same waiting crosscheck twice.
                            self._active[job.target] = job
                            job._wants_slot = False
                            job._slot_granted = True
                        else:
                            self._active[job.target] = job
                            self._devices[job.target] = job
                    break
                if self._closed:
                    return
                if not starts:
                    self._cond.wait(timeout=0.2)
                    continue
            crosschecks = [job for job in starts if isinstance(job, CrosscheckJob)]
            plain = [job for job in starts if not isinstance(job, CrosscheckJob)]
            for job in crosschecks:
                with self._cond:
                    self._cond.notify_all()
            for job in plain:
                try:
                    started = job._start()
                except BaseException:
                    with self._cond:
                        self._active.pop(job.target, None)
                        self._devices.pop(job.target, None)
                        self._active_count -= 1
                        self._cond.notify_all()
                    raise
                if not started:
                    with self._cond:
                        self._active.pop(job.target, None)
                        self._devices.pop(job.target, None)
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
                        if isinstance(job, CrosscheckJob):
                            job._publish_result('cancelled', None, None,
                                                None, None, None)
                        else:
                            job._publish_locked('cancelled', None)
                    else:
                        job._cancel_requested = True
                        job._cancel_accepted = True
                if isinstance(job, CrosscheckJob):
                    # Wake a driver waiting for its next slot, and terminate
                    # whatever stage currently owns the device.
                    with job._driver_cond:
                        job._driver_cond.notify_all()
                    phase = job._current_phase
                    if phase is not None:
                        phase.cancel()
                    with self._cond:
                        job._release_granted_slot()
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


def _console_timeout(timeout):
    """Validate the 0..30 second timeout used by every console entry point."""
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 <= timeout <= 30:
        raise ValueError('timeout must be a finite number of seconds between 0 and 30')
    return timeout


class ConsoleError(Exception):
    """A terminal-console operation was refused or failed; `reason` says why.

    One of 'closed', 'busy', 'no_foreground', 'exec_failed', 'ready_failed',
    'ready_timeout' or 'input_timeout'. For 'input_timeout', `written` is the
    prefix length of this call that already reached the PTY. For
    'exec_failed', `errno` carries the system error code.
    """

    def __init__(self, reason, *, written=0, errno=None):
        self.reason = reason
        self.written = written
        self.errno = errno
        super().__init__(f'terminal console operation rejected: {reason}')


def _result_from_status(status):
    """Map a raw waitpid status to the public (state, signal, exit_code) view."""
    if os.WIFSTOPPED(status):
        return 'stopped', os.WSTOPSIG(status), None
    if os.WIFEXITED(status):
        return 'exited', None, os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 'exited', None, -os.WTERMSIG(status)
    return 'exited', None, None


def _reap_child(pid, timeout=0.0):
    """Reap `pid` without blocking for long; True once gone or already reaped."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            found, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return True
        if found:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)


def _send_message(sock, payload):
    sock.sendall(json.dumps(payload, separators=(',', ':')).encode('ascii') + b'\n')


def _relay_output(master, out_fd):
    """Drain the PTY master into the caller's bounded pipe forever.

    The bounded pipe applies backpressure when the caller falls behind, so
    retention never grows without limit, while the kernel PTY buffer is still
    drained promptly whenever the caller keeps up.
    """
    while True:
        try:
            ready, _, _ = select.select([master], [], [], 0.1)
        except (OSError, ValueError):
            return
        if not ready:
            continue
        try:
            data = os.read(master, 65536)
        except BlockingIOError:
            continue
        except OSError:
            return
        if not data:
            return
        view = memoryview(data)
        while view:
            try:
                count = os.write(out_fd, view)
            except BlockingIOError:
                select.select([], [out_fd], [], 0.05)
                continue
            except OSError:
                return
            view = view[count:]


class _ConsoleLeader:
    """Session leader forked by :class:`JobControlTerminal`; owns the PTY.

    It establishes the controlling session, runs the idle foreground process
    group, spawns each job into its own process group, enforces the b'R'/b'G'
    readiness protocol, captures the real kernel stop state and restores the
    idle foreground plus initial modes around every handoff. Only the lead
    process runs here; it talks to the caller over a socketpair.
    """

    def __init__(self, master, slave, control, output_fd, rows, columns):
        self._master = master
        self._slave = slave
        self._control = control
        self._output_fd = output_fd
        self._rows = rows
        self._columns = columns
        self._pid = os.getpid()
        self._pgid = self._pid
        self._jobs = {}                 # job_id -> root process-group id
        self._done = set()              # successfully started ids, kept until close
        self._foreground = None         # job_id holding the console, if any
        self._saved = {}                # job_id -> full termios captured at stop
        self._lock = threading.Lock()
        self._initial = None
        self._pending = b''
        self._sig_r = self._sig_w = -1
        self._exited = None             # (pid, status) seen during readiness
        self._ready_eof = False         # readiness fd closed before b'R'

    # -- startup --------------------------------------------------------

    def run(self):
        os.setsid()
        ioctl(self._slave, termios.TIOCSCTTY, 0)
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        signal.signal(signal.SIGTTIN, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGQUIT, signal.SIG_IGN)
        self._sig_r, self._sig_w = os.pipe()
        os.set_blocking(self._sig_r, False)
        os.set_blocking(self._sig_w, False)
        for fd in (self._master, self._control.fileno(), self._output_fd,
                   self._slave, self._sig_r, self._sig_w):
            try:
                os.set_inheritable(fd, False)
            except OSError:
                pass
        self._initial = self._initial_attrs()
        self._apply_initial()
        signal.signal(signal.SIGCHLD, self._on_sigchld)
        threading.Thread(target=_relay_output, args=(self._master, self._output_fd),
                         name='JobControlTerminal.output', daemon=True).start()
        self._send({'t': 'init'})
        try:
            while True:
                try:
                    ready, _, _ = select.select([self._control, self._sig_r], [], [], 0.2)
                except InterruptedError:
                    continue
                except OSError:
                    break
                if self._sig_r in ready:
                    self._drain_sigpipe()
                    with self._lock:
                        self._collect_children()
                if self._control in ready:
                    try:
                        raw = self._control.recv(65536)
                    except InterruptedError:
                        continue
                    except OSError:
                        break
                    if not raw:
                        break
                    self._pending += raw
                    while b'\n' in self._pending:
                        line, self._pending = self._pending.split(b'\n', 1)
                        if line:
                            try:
                                self._dispatch(json.loads(line.decode('ascii')))
                            except (ValueError, KeyError):
                                pass
        finally:
            self._shutdown()

    def _on_sigchld(self, signum, frame):
        # Self-pipe only: a signal handler must not take locks or call waitpid,
        # because it runs asynchronously in the main thread.
        if self._sig_w >= 0:
            try:
                os.write(self._sig_w, b'x')
            except OSError:
                pass

    def _drain_sigpipe(self):
        while True:
            try:
                if not os.read(self._sig_r, 512):
                    return
            except BlockingIOError:
                return
            except OSError:
                return

    def _initial_attrs(self):
        attrs = termios.tcgetattr(self._slave)
        attrs[3] |= termios.ICANON | termios.ECHO | termios.ISIG
        attrs[2] |= termios.CS8
        attrs[6][termios.VINTR] = b'\x03'
        attrs[6][termios.VSUSP] = b'\x1a'
        return attrs

    def _apply_initial(self):
        termios.tcsetattr(self._slave, termios.TCSANOW, self._initial)
        ioctl(self._slave, termios.TIOCSWINSZ,
              struct.pack('HHHH', self._rows, self._columns, 0, 0))

    def _idle(self):
        """Reset initial modes, discard pending input, hand over the console."""
        self._apply_initial()
        # A stopped or exited job may have left unread bytes in the input
        # queue; flushing the line discipline clears them so they can never
        # reach a later job.
        try:
            ioctl(self._slave, termios.TCFLSH, termios.TCIFLUSH)
        except OSError:
            pass
        try:
            os.tcsetpgrp(self._slave, self._pgid)
        except OSError:
            pass
        self._foreground = None

    def _send(self, payload):
        try:
            _send_message(self._control, payload)
        except OSError:
            pass

    # -- command handling ----------------------------------------------

    def _dispatch(self, message):
        kind = message['t']
        if kind == 'spawn':
            self._spawn(message)
        elif kind == 'cont':
            with self._lock:
                self._signal_job_cont(message['id'])
        elif kind == 'close':
            self._shutdown()
            os._exit(0)

    def _spawn(self, message):
        job_id = message['id']
        argv = message['argv']
        with self._lock:
            if job_id in self._done or self._foreground is not None:
                self._send({'t': 'spawn', 'id': job_id, 'error': 'refused'})
                return
            ready_other, ready_self = socket.socketpair()
            try:
                os.set_inheritable(ready_other.fileno(), True)
                pid = self._posix_spawn(ready_other, argv)
            except OSError as error:
                ready_other.close()
                ready_self.close()
                self._send({'t': 'spawn', 'id': job_id,
                            'error': 'exec_failed', 'errno': error.errno or errno.EINVAL})
                return
            ready_other.close()
            self._jobs[job_id] = pid
            reason = self._readiness(pid, ready_self, message['timeout'])
            if reason is not None:
                ready_self.close()
                self._jobs.pop(job_id, None)
                self._reclaim(pid)
                self._send({'t': 'spawn', 'id': job_id, 'error': reason})
                return
            # Ready: the candidate is blocked reading b'G' in its own group.
            # Hand it the console in initial mode, then release it.
            try:
                self._apply_initial()
                os.tcsetpgrp(self._slave, pid)
                ready_self.send(b'G')
            except OSError:
                ready_self.close()
                self._jobs.pop(job_id, None)
                self._reclaim(pid)
                self._send({'t': 'spawn', 'id': job_id, 'error': 'ready_failed'})
                return
            ready_self.close()
            self._done.add(job_id)
            self._foreground = job_id
            self._send({'t': 'spawn', 'id': job_id, 'pid': pid, 'pgid': pid})

    def _posix_spawn(self, ready, argv):
        slave = self._slave
        ready_fd = ready.fileno()
        target = 3 if slave != 3 else 4
        actions = [
            (os.POSIX_SPAWN_DUP2, slave, 0),
            (os.POSIX_SPAWN_DUP2, slave, 1),
            (os.POSIX_SPAWN_DUP2, slave, 2),
            (os.POSIX_SPAWN_DUP2, ready_fd, target),
        ]
        if ready_fd != target:
            actions.append((os.POSIX_SPAWN_CLOSE, ready_fd))
        if slave > 2 and slave != target:
            actions.append((os.POSIX_SPAWN_CLOSE, slave))
        env = dict(os.environ)
        env['DIAGNOSTIC_READY_FD'] = str(target)
        defaults = [signal.SIGINT, signal.SIGQUIT, signal.SIGTTOU, signal.SIGTTIN,
                    signal.SIGTERM, signal.SIGCHLD, signal.SIGCONT, signal.SIGPIPE]
        return os.posix_spawn(
            argv[0], list(argv), env,
            file_actions=actions, setpgroup=0,
            setsigdef=defaults, setsigmask=[])

    def _readiness(self, pid, ready_sock, timeout):
        """Run the b'R' handshake; None once released, else a failure reason."""
        try:
            ready_sock.setblocking(False)
        except OSError:
            pass
        self._exited = None
        self._ready_eof = False
        deadline = time.monotonic() + timeout
        if timeout > 0:
            # A positive timeout always grants the spawn itself a short window,
            # even when no readiness byte is expected; timeout=0 means no wait.
            deadline += 0.2
        first = self._first_byte(pid, ready_sock, deadline)
        if first is None:
            # Closing the readiness descriptor without b'R' (or dying first)
            # is a failure, never a mere timeout, because no byte can follow.
            if self._ready_eof or self._exited is not None:
                return 'ready_failed'
            if timeout <= 0:
                return 'ready_failed'
            return 'ready_timeout'
        return None if first == b'R' else 'ready_failed'

    def _first_byte(self, pid, sock, deadline):
        """First readiness byte; None on timeout, early death or bare EOF."""
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                try:
                    ready, _, _ = select.select([sock], [], [], 0)
                except OSError:
                    ready = []
            else:
                try:
                    ready, _, _ = select.select([sock], [], [], min(remaining, 0.01))
                except OSError:
                    return None
            if ready:
                # Read before consulting waitpid: a program that wrote b'R' and
                # then exited keeps those bytes readable after its fd closes.
                try:
                    data = sock.recv(1)
                except BlockingIOError:
                    data = None
                if data == b'':
                    self._ready_eof = True
                    return None         # closed before reporting readiness
                if data:
                    return data
            try:
                found, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                self._exited = (pid, 0)
                return None
            if found:
                self._exited = (pid, status)
                return None
            if remaining <= 0:
                return None

    def _reclaim(self, pid):
        """SIGKILL and reap a failed candidate, then restore the idle group."""
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if not _reap_child(pid):
            # A pending stop can defer death until SIGCONT lands.
            try:
                os.killpg(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
            _reap_child(pid, timeout=2.0)
        self._idle()

    # -- job-control signals -------------------------------------------

    def _collect_children(self):
        # Called with self._lock held, from the main loop.
        while True:
            try:
                found, status = os.waitpid(-1, os.WNOHANG | os.WUNTRACED)
            except ChildProcessError:
                return
            if not found:
                return
            self._handle_status(found, status)

    def _handle_status(self, pid, status):
        job_id = next((name for name, group in self._jobs.items() if group == pid), None)
        if os.WIFSTOPPED(status):
            if job_id is None or self._foreground != job_id:
                return
            # Save the paused program's complete termios, then hand the console
            # back to the idle group in its initial modes before reporting.
            self._saved[job_id] = termios.tcgetattr(self._slave)
            self._idle()
            self._send({'t': 'status', 'id': job_id, 'state': 'stopped',
                        'signal': os.WSTOPSIG(status), 'exit_code': None})
            return
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            state, signo, code = _result_from_status(status)
            if job_id is not None:
                if self._foreground == job_id:
                    self._idle()
                self._jobs.pop(job_id, None)
                self._saved.pop(job_id, None)
            self._send({'t': 'status', 'id': job_id, 'state': 'exited',
                        'signal': signo, 'exit_code': code})

    def _signal_job_cont(self, job_id):
        pid = self._jobs.get(job_id)
        if pid is None:
            self._send({'t': 'refused', 'id': job_id})
            return
        saved = self._saved.get(job_id)
        try:
            if saved is not None:
                termios.tcsetattr(self._slave, termios.TCSANOW, saved)
            os.tcsetpgrp(self._slave, pid)
            os.killpg(pid, signal.SIGCONT)
        except OSError:
            self._send({'t': 'refused', 'id': job_id})
            return
        self._saved.pop(job_id, None)
        self._foreground = job_id
        self._send({'t': 'resumed', 'id': job_id})

    # -- teardown ------------------------------------------------------

    def _shutdown(self):
        with self._lock:
            for group in list(self._jobs.values()):
                try:
                    os.killpg(group, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    os.killpg(group, signal.SIGCONT)
                except ProcessLookupError:
                    pass
            deadline = time.monotonic() + 1.0
            while True:
                try:
                    found, _ = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                if not found:
                    if time.monotonic() >= deadline:
                        break
                    time.sleep(0.01)
            self._jobs.clear()
            if self._output_fd >= 0:
                try:
                    os.close(self._output_fd)
                except OSError:
                    pass
                self._output_fd = -1


class _ConsoleJob:
    """Caller-side record for one successful JobControlTerminal job."""

    __slots__ = ('job_id', 'pid', 'pgid', 'state', 'signal', 'exit_code')

    def __init__(self, job_id, pid):
        self.job_id = job_id
        self.pid = pid
        self.pgid = pid
        self.state = 'running'
        self.signal = None
        self.exit_code = None


class JobControlTerminal:
    """Rotate one real controlling terminal between trusted local diagnostics.

    ``JobControlTerminal(*, rows=24, columns=80)`` owns a pseudoterminal whose
    slave is a genuine controlling terminal. A private session leader forms
    the idle foreground process group while no job owns the console. Each
    started job runs in its own process group; stopping it saves its complete
    termios and hands the console back to the idle group in the initial modes,
    so a later job never inherits the previous program's terminal settings.

    Diagnostics that need a startup phase that does not touch the terminal
    receive a private bidirectional descriptor named by ``DIAGNOSTIC_READY_FD``.
    They write ``b'R'`` once ready, then wait for ``b'G'``. Only after the job's
    process group is the kernel's real foreground group and the terminal is in
    the initial modes is ``b'G'`` sent, so the released program can immediately
    open ``/dev/tty`` and query that foreground group.
    """

    MAX_JOBS = 8
    MAX_DATA = 4096

    def __init__(self, *, rows=24, columns=80):
        TerminalSession._size(rows, columns)
        self._closed = False
        self._jobs = {}                 # job_id -> _ConsoleJob
        self._done_ids = set()          # successfully started ids, kept until close
        self._foreground = None         # job_id that owns the console, else None
        self._rows = rows
        self._columns = columns
        self._buffer = b''
        self._replies = {}              # job_id -> leader messages
        self._spawn_replies = {}
        self._init_seen = False
        self._leader_dead = False

        master, slave = pty.openpty()
        out_r, out_w = os.pipe()
        control_parent, control_child = socket.socketpair()
        pid = os.fork()
        if pid == 0:  # pragma: no cover - the forked session leader
            try:
                control_parent.close()
                os.close(out_r)
                leader = _ConsoleLeader(
                    master, slave, control_child, out_w, rows, columns)
                leader.run()
            finally:
                os._exit(0)
        control_child.close()
        os.close(out_w)
        os.close(slave)
        os.set_blocking(master, False)
        os.set_blocking(out_r, False)
        self._leader_pid = pid
        self._master = master
        self._out_fd = out_r
        self._control = control_parent
        deadline = time.monotonic() + 5.0
        while not self._init_seen and not self._leader_dead:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self._read_control(min(remaining, 0.2))
        if not self._init_seen:
            self.close()
            raise RuntimeError('the terminal session leader did not start')

    # -- control channel -------------------------------------------------

    def _read_control(self, timeout):
        if self._leader_dead:
            return
        try:
            ready, _, _ = select.select([self._control], [], [], timeout)
        except OSError:
            self._leader_dead = True
            return
        if not ready:
            return
        try:
            raw = self._control.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            self._leader_dead = True
            return
        if not raw:
            self._leader_dead = True
            return
        self._buffer += raw
        while b'\n' in self._buffer:
            line, self._buffer = self._buffer.split(b'\n', 1)
            if not line:
                continue
            try:
                message = json.loads(line.decode('ascii'))
            except ValueError:
                continue
            self._ingest(message)

    def _ingest(self, message):
        kind = message.get('t')
        if kind == 'init':
            self._init_seen = True
            return
        job_id = message.get('id')
        if kind == 'status':
            job = self._jobs.get(job_id)
            if job is not None:
                job.state = message['state']
                job.signal = message['signal']
                job.exit_code = message['exit_code']
            # The leader hands the console back to the idle group on both a
            # stop and an exit, so either report clears our foreground view.
            if self._foreground == job_id:
                self._foreground = None
            return
        if kind == 'spawn':
            self._spawn_replies[job_id] = message
            return
        if kind == 'resumed':
            job = self._jobs.get(job_id)
            if job is not None:
                job.state = 'running'
                job.signal = None
                job.exit_code = None
                self._foreground = job_id
            return
        self._replies.setdefault(job_id, []).append(message)

    def _pump(self, deadline, predicate):
        while True:
            if predicate():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._read_control(0)
                return predicate()
            self._read_control(min(remaining, 0.2))

    def _send(self, payload):
        _send_message(self._control, payload)

    def _check_open(self):
        if self._closed:
            raise ConsoleError('closed')

    def _refresh(self):
        """Take already-pending leader reports without waiting.

        Callers consult `_foreground` synchronously; folding in a queued
        status first prevents a just-exited job from looking busy.
        """
        self._read_control(0)

    # -- launching -------------------------------------------------------

    def start(self, job_id, command, *, timeout=2):
        """Start `command` on the idle console; returns ``{'pid', 'pgid'}``."""
        _console_timeout(timeout)
        DiagnosticBatch._validate_label(job_id, 'job_id')
        argv = DiagnosticBatch._validate_command(command)
        if self._closed:
            raise ConsoleError('closed')
        if job_id in self._done_ids:
            raise ValueError(f'job_id {job_id!r} was already started in this session')
        if len(self._done_ids) >= self.MAX_JOBS:
            raise ValueError('terminal session already started its 8 jobs')
        self._refresh()
        if self._foreground is not None:
            raise ConsoleError('busy')
        # Clear stale replies for this retried ID: only a fresh answer counts.
        self._spawn_replies.pop(job_id, None)
        self._replies.pop(job_id, None)
        try:
            self._send({'t': 'spawn', 'id': job_id, 'argv': argv, 'timeout': timeout})
        except OSError:
            self._leader_dead = True
            raise ConsoleError('closed') from None
        wait = (timeout + 0.4) if timeout > 0 else 0.4
        deadline = time.monotonic() + wait
        if not self._pump(deadline, lambda: job_id in self._spawn_replies):
            # The leader did not answer in time. If it is slow (not dead) the
            # ID was never marked used, so the caller may retry it.
            raise ConsoleError('ready_timeout')
        reply = self._spawn_replies.pop(job_id)
        error = reply.get('error')
        if error == 'refused':
            raise ConsoleError('busy')
        if error == 'exec_failed':
            raise ConsoleError('exec_failed', errno=reply.get('errno'))
        if error in ('ready_failed', 'ready_timeout'):
            raise ConsoleError(error)
        if error is not None:
            raise ConsoleError('ready_failed')
        job = _ConsoleJob(job_id, reply['pid'])
        self._jobs[job_id] = job
        self._done_ids.add(job_id)
        self._foreground = job_id
        return {'pid': job.pid, 'pgid': job.pgid}

    # -- terminal input and output --------------------------------------

    def write(self, data, *, timeout=2):
        """Deliver 1..4096 bytes to the shared PTY; returns bytes written."""
        _console_timeout(timeout)
        self._check_open()
        try:
            view = memoryview(data).cast('B')
        except TypeError:
            raise ValueError('data must be a bytes-like object') from None
        if not 1 <= len(view) <= self.MAX_DATA:
            raise ValueError('data must hold between 1 and 4096 bytes')
        self._refresh()
        if self._foreground is None:
            raise ConsoleError('no_foreground')
        deadline = time.monotonic() + timeout
        written = 0
        while written < len(view):
            if self._closed:
                raise ConsoleError('closed')
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ConsoleError('input_timeout', written=written)
            try:
                select.select([], [self._master], [], remaining)
            except (OSError, ValueError):
                raise ConsoleError('input_timeout', written=written) from None
            try:
                written += os.write(self._master, view[written:])
            except BlockingIOError:
                continue
            except OSError as error:
                if error.errno == errno.EIO:
                    raise ConsoleError('input_timeout', written=written) from None
                raise
        return written

    def read(self, *, timeout=2):
        """Return up to 4096 readable output bytes; idle timeout raises."""
        _console_timeout(timeout)
        self._check_open()
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining < 0:
                remaining = 0
            try:
                ready, _, _ = select.select([self._out_fd], [], [], remaining)
            except (OSError, ValueError):
                raise TimeoutError('terminal output timed out') from None
            if ready:
                try:
                    return os.read(self._out_fd, self.MAX_DATA)
                except BlockingIOError:
                    pass
            if time.monotonic() >= deadline:
                raise TimeoutError('terminal output timed out')

    # -- stop, wait and resume ------------------------------------------

    def wait(self, job_id, *, timeout=2):
        """Wait for `job_id` to stop or exit and report its state."""
        _console_timeout(timeout)
        self._check_open()
        job = self._jobs.get(job_id)
        if job is None:
            raise ValueError(f'unknown job_id {job_id!r}')
        deadline = time.monotonic() + timeout
        if not self._pump(deadline, lambda: job.state in ('stopped', 'exited')):
            raise TimeoutError(f'job {job_id!r} is still running')
        return {'state': job.state, 'signal': job.signal, 'exit_code': job.exit_code}

    def resume(self, job_id):
        """Continue a stopped job in the foreground with its saved termios."""
        self._check_open()
        job = self._jobs.get(job_id)
        if job is None:
            raise ValueError(f'unknown job_id {job_id!r}')
        self._refresh()
        if self._foreground is not None:
            raise ConsoleError('busy')
        if job.state != 'stopped':
            raise ConsoleError('not_stopped')
        self._replies.pop(job_id, None)
        try:
            self._send({'t': 'cont', 'id': job_id})
        except OSError:
            self._leader_dead = True
            raise ConsoleError('closed') from None
        def settled():
            return (job.state == 'running'
                    or any(m.get('t') == 'refused' for m in self._replies.get(job_id, ())))

        deadline = time.monotonic() + 2.0
        if not self._pump(deadline, settled) or job.state != 'running':
            raise ConsoleError('not_stopped')

    # -- teardown --------------------------------------------------------

    def close(self):
        """Kill and reap every job, close the device; idempotent."""
        if self._closed:
            return
        self._closed = True
        try:
            self._send({'t': 'close'})
        except OSError:
            pass
        if not _reap_child(self._leader_pid, timeout=3.0):
            try:
                os.kill(self._leader_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            for job in list(self._jobs.values()):
                try:
                    os.killpg(job.pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            _reap_child(self._leader_pid, timeout=1.0)
        for item in (self._control, self._master, self._out_fd):
            try:
                if isinstance(item, socket.socket):
                    item.close()
                else:
                    os.close(item)
            except OSError:
                pass
        self._control = self._master = self._out_fd = -1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
