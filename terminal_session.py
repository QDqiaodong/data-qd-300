"""Attach a local interactive child to a POSIX pseudoterminal."""
import errno
import math
import os
import pty
import select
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
