"""Attach a local interactive child to a POSIX pseudoterminal."""
import errno
import os
import pty
import select
import struct
import subprocess
import termios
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
