"""Hot-reloadable local diagnostic gateway over a Unix stream socket.

``DiagnosticGateway(directory, commands, *, max_running=2, output_limit=4096)``
serves one JSON-per-connection protocol on ``gateway.address``.  The gateway
object in the caller's process is the durable supervisor/core: it owns the
accepted records, the global running-slot budget and every diagnostic's real
PTY capture.  Each generation is a real OS *control process*
(``python terminal_gateway.py _control ...``) that owns the listening socket,
validates frames and judges new names against its own command table.

``replace`` starts a fresh candidate control process.  The candidate itself
runs the caller-supplied ``probe`` argv once; only a zero exit publishes it.
On success the old control process is gracefully retired and reaped and the
candidate binds the same socket path; the supervisor keeps every accepted
record and every running diagnostic (same PID, same PTY) alive across the
switch.  On failure the old generation and address are untouched and the
candidate/probe are reclaimed before ``GatewayUpdateError`` is raised.
"""
import base64
import errno
import hashlib
import hmac
import json
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Mapping

from terminal_session import DiagnosticBatch, DiagnosticJob, _batch_timeout

GATEWAY_SOCKET_NAME = 'gateway.sock'

MAX_COMMANDS = 32
MAX_RECORDS = 64
MAX_UPGRADE_ATTEMPTS = 8
MAX_FRAME_BYTES = 4096
CLIENT_READ_TIMEOUT = 15.0
RPC_TIMEOUT = 30.0
LIFECYCLE_TIMEOUT = 10.0

# Evidence snapshot framing and staging limits (see the module task contract).
EVIDENCE_FD_ENV = 'DIAGNOSTIC_EVIDENCE_FD'
EVIDENCE_HEADER_BYTES = 8
EVIDENCE_LIMIT_MIN = 1
EVIDENCE_LIMIT_MAX = 1 << 20          # one per-submit evidence_limit, 1 MiB
EVIDENCE_BUDGET_MAX = 8 << 20          # gateway-wide evidence_budget, 8 MiB
EVIDENCE_READ_MAX = 65536              # reader.read upper bound
EVIDENCE_READ_DEFAULT = 32768
EVIDENCE_MAX_READERS = 8              # concurrent handles per evidence item
EVIDENCE_CHUNK = 4096                 # bounded capture/read workspace
EVIDENCE_SPOOL_DIRNAME = 'evidence-spool'
EVIDENCE_SETTLE_WAIT = 10.0


class EvidenceError(Exception):
    """An evidence operation was refused or an evidence verdict is failure.

    ``reason`` is one of ``unknown_request``, ``not_requested``, ``pending``,
    ``archived``, ``reader_capacity``, ``overflow``, ``invalid_evidence``,
    ``incomplete``, ``invalid_receipt`` or ``closed``.
    """

    def __init__(self, reason):
        self.reason = reason
        super().__init__(f'evidence operation rejected: {reason}')


class GatewayUpdateError(Exception):
    """A control-process upgrade failed.

    ``reason`` is one of ``'start_failed'`` (the candidate process could not
    be launched; ``candidate_pid`` is ``None``), ``'probe_failed'`` (the
    candidate ran the probe but it could not be executed or returned a
    non-zero status) or ``'probe_timeout'`` (the probe was not ready before
    the upgrade deadline).  ``candidate_pid`` is the actually started
    candidate PID for the probe failures.
    """

    def __init__(self, reason, candidate_pid):
        self.reason = reason
        self.candidate_pid = candidate_pid
        super().__init__(
            f'gateway update rejected: {reason} (candidate_pid={candidate_pid})')


class _RpcError(Exception):
    """The peer answered an RPC with an error string."""


class _Channel:
    """Newline-JSON multiplexed request/response channel over one socket.

    Every request carries a correlation id; responses echo it.  Incoming
    requests are dispatched to handler threads so one slow call (a probe)
    never blocks response routing.
    """

    def __init__(self, sock, handler=None):
        self._sock = sock
        self._handler = handler
        self._send_lock = threading.Lock()
        self._id_lock = threading.Lock()
        self._next_id = 0
        self._pending_lock = threading.Lock()
        self._pending = {}
        self._rbuf = b''
        self._closed = False
        self._reader = threading.Thread(
            target=self._read_loop, name='gateway.channel.reader', daemon=True)
        self._reader.start()

    # -- framing ---------------------------------------------------------

    def _send(self, message):
        data = json.dumps(message, separators=(',', ':')).encode('utf-8') + b'\n'
        with self._send_lock:
            self._sock.sendall(data)

    def call(self, method, timeout=RPC_TIMEOUT, **params):
        with self._id_lock:
            self._next_id += 1
            rid = self._next_id
        event = threading.Event()
        box = {}
        with self._pending_lock:
            self._pending[rid] = (event, box)
        message = {'id': rid, 'm': method}
        message.update(params)
        self._send(message)
        if not event.wait(timeout):
            with self._pending_lock:
                self._pending.pop(rid, None)
            raise TimeoutError(f'gateway control RPC {method!r} timed out')
        with self._pending_lock:
            self._pending.pop(rid, None)
        if 'err' in box:
            raise _RpcError(box['err'])
        return box.get('r')

    def close(self):
        # Always tear the fd down even if the reader already observed EOF and
        # flipped ``_closed``; Socket.close is idempotent at the C level.
        sock = self._sock
        self._closed = True
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    # -- reader ----------------------------------------------------------

    def _read_loop(self):
        try:
            while True:
                try:
                    data = self._sock.recv(65536)
                except OSError:
                    break
                if not data:
                    break
                self._rbuf += data
                while b'\n' in self._rbuf:
                    line, self._rbuf = self._rbuf.split(b'\n', 1)
                    if not line.strip():
                        continue
                    try:
                        message = json.loads(line.decode('utf-8'))
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if isinstance(message, dict):
                        self._dispatch(message)
        finally:
            self._closed = True
            with self._pending_lock:
                pending = list(self._pending.values())
                self._pending.clear()
            for event, box in pending:
                box['err'] = 'channel_closed'
                event.set()

    def _dispatch(self, message):
        rid = message.get('id')
        if rid is not None and ('r' in message or 'err' in message):
            with self._pending_lock:
                item = self._pending.get(rid)
            if item is not None:
                event, box = item
                if 'err' in message:
                    box['err'] = message['err']
                else:
                    box['r'] = message.get('r')
                event.set()
            return
        if 'm' in message and self._handler is not None:
            threading.Thread(
                target=self._run_handler, args=(message,),
                name='gateway.channel.handler', daemon=True).start()

    def _run_handler(self, message):
        rid = message.get('id')
        try:
            result = self._handler(message['m'], message)
            if rid is not None:
                self._send({'id': rid, 'r': result})
        except Exception as exc:  # noqa: BLE001 - reported back over RPC
            if rid is not None:
                try:
                    self._send({'id': rid, 'err': f'{type(exc).__name__}: {exc}'})
                except OSError:
                    pass


class _SlotManager:
    """Minimal batch-like slot registry consumed by :class:`DiagnosticJob`."""

    def __init__(self, max_running, output_limit):
        self._cond = threading.Condition()
        self._output_limit = output_limit
        self._active = {}          # request_id -> DiagnosticJob holding a slot
        self._active_count = 0
        self._closed = False


class _Record:
    """One accepted request, retained for the whole gateway lifecycle."""

    __slots__ = ('request_id', 'name', 'evidence_limit', 'generation',
                 'pid', 'job', 'evidence')

    def __init__(self, request_id, name, evidence_limit, generation, job, pid,
                 evidence=None):
        self.request_id = request_id
        self.name = name
        self.evidence_limit = evidence_limit
        self.generation = generation
        self.pid = pid
        self.job = job
        self.evidence = evidence


class _Admission:
    """In-flight claim for a request id so concurrent identical submits
    produce exactly one diagnostic and every waiter gets the same verdict."""

    __slots__ = ('name', 'evidence_limit', 'event', 'response', 'track')

    def __init__(self, name, evidence_limit=None):
        self.name = name
        self.evidence_limit = evidence_limit
        self.event = threading.Event()
        self.response = None
        self.track = None

    def settle(self, response):
        self.response = response
        self.event.set()

    def wait(self, timeout=RPC_TIMEOUT):
        self.event.wait(timeout)
        return self.response


def _valid_label(value):
    return type(value) is str and 1 <= len(value) <= 64


def _validate_commands(commands):
    """Validate a caller command table with DiagnosticBatch label/argv rules."""
    if isinstance(commands, Mapping):
        items = list(commands.items())
    elif isinstance(commands, (list, tuple)):
        items = []
        for pair in commands:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError(
                    'commands must be a mapping of name to argv or a sequence '
                    'of (name, argv) pairs')
            items.append((pair[0], pair[1]))
    else:
        raise ValueError('commands must be a mapping of command names to argv')
    if not 1 <= len(items) <= MAX_COMMANDS:
        raise ValueError(f'command table must contain 1 to {MAX_COMMANDS} names')
    table = {}
    for name, argv in items:
        DiagnosticBatch._validate_label(name, 'command name')
        table[name] = DiagnosticBatch._validate_command(argv)
    return table


def _send_frame(sock, payload):
    data = json.dumps(payload, separators=(',', ':')).encode('utf-8') + b'\n'
    sock.sendall(data)


def _read_request_frame(conn):
    """Read one newline-framed request.

    Returns the frame bytes including the newline, ``None`` for a clean
    idle/EOF connection, or the sentinel ``b'__too_long__'`` when the frame
    exceeds 4096 bytes including its newline.
    """
    data = b''
    while True:
        try:
            chunk = conn.recv(4096)
        except socket.timeout:
            return None
        except OSError:
            return None
        if not chunk:
            return data if data else None
        data += chunk
        if b'\n' in data:
            line = data.split(b'\n', 1)[0]
            if len(line) + 1 > MAX_FRAME_BYTES:
                return b'__too_long__'
            return line + b'\n'
        if len(data) > MAX_FRAME_BYTES:
            # The terminating newline would only grow the frame further.
            return b'__too_long__'


def _valid_evidence_limit(value):
    # ``type(x) is int`` rejects bools (``True`` is not a valid limit).
    return type(value) is int and EVIDENCE_LIMIT_MIN <= value <= EVIDENCE_LIMIT_MAX


def _parse_request(obj):
    """Strictly validate the accepted request shapes; return a tuple."""
    if type(obj) is not dict:
        return None
    op = obj.get('op')
    if op == 'submit':
        request_id, name = obj.get('request_id'), obj.get('name')
        if not _valid_label(request_id) or not _valid_label(name):
            return None
        if 'evidence_limit' in obj:
            if set(obj.keys()) != {'op', 'request_id', 'name', 'evidence_limit'}:
                return None
            evidence_limit = obj.get('evidence_limit')
            if not _valid_evidence_limit(evidence_limit):
                return None
        else:
            if set(obj.keys()) != {'op', 'request_id', 'name'}:
                return None
            evidence_limit = None
        return ('submit', request_id, name, evidence_limit)
    if op == 'status':
        if set(obj.keys()) != {'op', 'request_id'}:
            return None
        request_id = obj.get('request_id')
        if not _valid_label(request_id):
            return None
        return ('status', request_id)
    return None


def _check_local_peer(conn):
    """Only same-uid local callers are trusted. AF_UNIX is already local; the
    credential check additionally rejects any other local user."""
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                              struct.calcsize('iii'))
        _pid, uid, _gid = struct.unpack('iii', raw)
    except OSError:
        return True  # platform without SO_PEERCRED: AF_UNIX stays local
    return uid == os.geteuid()


# ---------------------------------------------------------------------------
# Control-process side (runs as `python terminal_gateway.py _control ...`)
# ---------------------------------------------------------------------------

def _child_run_probe(probe_argv, timeout):
    """Run the trusted probe exactly once as a direct child.

    The probe is a simple direct-executable command without descendants.
    Returns the RPC result dict; timeout kills and reaps the probe.
    """
    started = time.monotonic()
    try:
        probe = subprocess.Popen(probe_argv)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {'outcome': 'exec_failed', 'errno': getattr(exc, 'errno', None)}
    try:
        remaining = float(timeout) - (time.monotonic() - started)
        try:
            rc = probe.wait(timeout=max(0.0, remaining))
        except subprocess.TimeoutExpired:
            try:
                probe.kill()
            except OSError:
                pass
            try:
                probe.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(probe.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    probe.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
            return {'outcome': 'timeout', 'pid': probe.pid}
    except BaseException:
        try:
            probe.kill()
            probe.wait(timeout=2.0)
        except OSError:
            pass
        raise
    if rc == 0:
        return {'outcome': 'ok', 'exit_code': 0, 'pid': probe.pid}
    return {'outcome': 'failed', 'exit_code': rc, 'pid': probe.pid}


def _bind_listener(state, address):
    try:
        os.unlink(address)
    except FileNotFoundError:
        pass
    except OSError:
        # A stale non-socket entry: bind below will report the real error.
        pass
    listen = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listen.bind(address)
        listen.listen(128)
        try:
            os.fchmod(listen.fileno(), 0o600)
        except OSError:
            pass
    except BaseException:
        listen.close()
        raise
    state['listen'] = listen
    thread = threading.Thread(
        target=_accept_loop, args=(state,), name='gateway-control.accept',
        daemon=True)
    thread.start()


def _accept_loop(state):
    listen = state['listen']
    while not state['stopping'].is_set():
        try:
            conn, _peer = listen.accept()
        except OSError:
            return
        with state['handler_cond']:
            state['handlers'] += 1
        thread = threading.Thread(
            target=_client_session, args=(conn, state),
            name='gateway-control.client', daemon=True)
        thread.start()


def _client_session(conn, state):
    try:
        if not _check_local_peer(conn):
            return
        conn.settimeout(CLIENT_READ_TIMEOUT)
        frame = _read_request_frame(conn)
        if frame is None:
            return
        if frame == b'__too_long__':
            _send_frame(conn, {'ok': False, 'reason': 'invalid_request'})
            return
        try:
            obj = json.loads(frame.decode('utf-8'))
            request = _parse_request(obj)
        except (ValueError, UnicodeDecodeError):
            request = None
        if request is None:
            response = {'ok': False, 'reason': 'invalid_request'}
        else:
            response = _dispatch_request(request, state)
        try:
            _send_frame(conn, response)
        except OSError:
            # The client may have vanished after writing; acceptance of the
            # request itself is already durable in the supervisor.
            pass
    except (OSError, ConnectionError):
        pass
    except Exception:  # noqa: BLE001 - a client must never kill the control process
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        with state['handler_cond']:
            state['handlers'] -= 1
            state['handler_cond'].notify_all()


def _dispatch_request(request, state):
    channel = state['channel']
    kind = request[0]
    if kind == 'status':
        return channel.call('status', request_id=request[1], timeout=RPC_TIMEOUT)
    _rid, request_id, name, evidence_limit = request
    looked = channel.call('lookup', request_id=request_id, timeout=RPC_TIMEOUT)
    if looked.get('exists'):
        if (looked.get('name') == name
                and looked.get('evidence_limit') == evidence_limit):
            return {'ok': True, 'generation': looked['generation'],
                    'pid': looked['pid']}
        return {'ok': False, 'reason': 'id_conflict'}
    # New id: this generation's own table makes the name decision first.
    if name not in state['commands']:
        return {'ok': False, 'reason': 'unknown_name'}
    return channel.call('admit', request_id=request_id, name=name,
                        generation=state['generation'],
                        evidence_limit=evidence_limit,
                        timeout=RPC_TIMEOUT)


def _child_shutdown(state):
    state['stopping'].set()
    listen = state.get('listen')
    if listen is not None:
        try:
            listen.close()
        except OSError:
            pass
    # Let in-flight one-request connections finish their supervisor RPC.
    deadline = time.monotonic() + 2.0
    with state['handler_cond']:
        while state['handlers'] > 0 and time.monotonic() < deadline:
            state['handler_cond'].wait(max(0.01, deadline - time.monotonic()))
    address = state.get('address')
    if address:
        try:
            os.unlink(address)
        except OSError:
            pass
    # The response to the shutdown RPC is flushed by the channel wrapper
    # before this timer fires; then the control process really exits.
    timer = threading.Timer(0.3, lambda: os._exit(0))
    timer.daemon = True
    timer.start()


def _control_main(mgmt_fd):
    mgmt = socket.socket(fileno=mgmt_fd)
    state = {
        'generation': None,
        'commands': {},
        'address': None,
        'listen': None,
        'stopping': threading.Event(),
        'handlers': 0,
        'handler_cond': threading.Condition(),
        'channel': None,
    }

    def handle(method, message):
        if method == 'hello':
            state['generation'] = int(message['generation'])
            state['commands'] = {
                str(name): list(argv) for name, argv in message['commands'].items()
            }
            return {'ok': True}
        if method == 'probe':
            return _child_run_probe(message['probe'], message.get('probe_timeout', 2))
        if method == 'activate':
            address = message['address']
            _bind_listener(state, address)
            state['address'] = address
            return {'pid': os.getpid()}
        if method == 'shutdown':
            _child_shutdown(state)
            return {'ok': True}
        raise ValueError(f'unknown control method {method!r}')

    channel = _Channel(mgmt, handler=handle)
    state['channel'] = channel
    while not state['stopping'].is_set():
        state['stopping'].wait(0.5)


# ---------------------------------------------------------------------------
# Evidence snapshots: bounded streaming capture, quota accounting, readers
# ---------------------------------------------------------------------------

def _write_all_fd(fd, data):
    """Write every byte of ``data`` to a regular/pipe fd, tolerating short writes."""
    view = memoryview(data)
    while view:
        try:
            count = os.write(fd, view)
        except BlockingIOError:
            select.select([], [fd], [], 0.05)
            continue
        if count <= 0:
            raise OSError('short evidence write')
        view = view[count:]


class _EvidenceTrack:
    """All state for one evidence-requested diagnostic.

    While the diagnostic runs the capture thread keeps only the 8-byte
    length header, counters and 4096-byte read workspaces in gateway memory;
    the streamed body prefix is spooled to a private file bounded by the
    reserved ``limit``.  At settlement a well-formed body is loaded once into
    the quota-counted ``body`` bytes and the spool is removed; failed
    evidence keeps only its verdict and refunds the whole reservation.
    """

    def __init__(self, request_id, limit):
        self.request_id = request_id
        self.limit = limit
        self.stop = threading.Event()
        self.done = threading.Event()
        self.thread = None

        # Pipe + private spool (opened by open_staging).
        self.read_fd = -1
        self.write_fd = -1
        self.spool_fd = -1
        self.spool_path = None

        # Streaming parser state (only the capture thread mutates these).
        self.header = bytearray()
        self.header_complete = False
        self.declared = None
        self.body_count = 0
        self.spool_written = 0
        self.overflow = False
        self.capture_error = None

        # Settlement / published state (guarded by the gateway state lock).
        self.settled = False
        self.status = 'pending'      # 'ok' or 'failed' after settlement
        self.reason = None           # 'overflow' or 'invalid_evidence'
        self.body = None             # immutable bytes for valid evidence
        self.sha256 = None
        self.receipt = None
        self.confirmed = False
        self.released = False
        self.handles = set()

    def open_staging(self, spool_dir):
        """Create the evidence pipe and a private bounded spool file."""
        read_fd, write_fd = os.pipe()
        spool_fd = -1
        spool_path = None
        try:
            os.set_blocking(read_fd, False)
            try:
                os.set_inheritable(write_fd, True)
            except OSError:
                pass
            os.makedirs(spool_dir, exist_ok=True)
            spool_path = os.path.join(
                spool_dir, f'ev-{os.getpid()}-{uuid.uuid4().hex}.spool')
            spool_fd = os.open(spool_path, os.O_RDWR | os.O_CREAT | os.O_EXCL,
                               0o600)
        except BaseException:
            for fd in (read_fd, write_fd, spool_fd):
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            if spool_path is not None:
                try:
                    os.unlink(spool_path)
                except OSError:
                    pass
            raise
        self.read_fd = read_fd
        self.write_fd = write_fd
        self.spool_fd = spool_fd
        self.spool_path = spool_path

    def start_capture(self):
        self.thread = threading.Thread(
            target=_evidence_capture_main, args=(self,),
            name=f'DiagnosticGateway.evidence.{self.request_id}', daemon=True)
        self.thread.start()

    def request_stop(self):
        self.stop.set()

    def join_capture(self, timeout=2.0):
        thread = self.thread
        if thread is not None and thread.is_alive():
            thread.join(timeout)

    def discard_spool(self):
        path = self.spool_path
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
        self.spool_path = None


def _evidence_capture_main(track):
    """Drain the evidence pipe into the header parser and bounded spool.

    The gateway always keeps draining so a slow/long diagnostic never blocks
    on the pipe for lack of a reader.  Body bytes beyond the reserved limit
    are counted for the overflow verdict but no longer spooled, so staging
    per running job stays bounded by the 8-byte header plus the limit-sized
    prefix and 4096-byte I/O chunks.
    """
    fd = track.read_fd
    spool_fd = track.spool_fd
    try:
        while not track.stop.is_set():
            try:
                ready, _, _ = select.select([fd], [], [], 0.1)
            except OSError:
                track.capture_error = 'select_failed'
                break
            if not ready:
                continue
            try:
                chunk = os.read(fd, EVIDENCE_CHUNK)
            except BlockingIOError:
                continue
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                track.capture_error = f'read_failed:{error.errno}'
                break
            if not chunk:
                break  # EOF: the diagnostic closed its evidence descriptor
            _feed_evidence_chunk(track, chunk)
    except Exception as exc:  # noqa: BLE001 - capture must never kill the gw
        track.capture_error = f'capture_failed:{type(exc).__name__}'
    finally:
        # Every byte handed to os.write is in the spool before done is set.
        if spool_fd >= 0:
            try:
                os.close(spool_fd)
            except OSError:
                pass
            track.spool_fd = -1
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
            track.read_fd = -1
        track.done.set()


def _feed_evidence_chunk(track, chunk):
    """Feed one raw pipe chunk through the 8-byte header / body parser."""
    if not track.header_complete:
        need = EVIDENCE_HEADER_BYTES - len(track.header)
        track.header.extend(chunk[:need])
        chunk = chunk[need:]
        if len(track.header) >= EVIDENCE_HEADER_BYTES:
            track.header_complete = True
            track.declared = struct.unpack('>Q', bytes(track.header))[0]
            if track.declared > track.limit:
                track.overflow = True
    if not chunk:
        return
    track.body_count += len(chunk)
    if track.body_count > track.limit:
        track.overflow = True
    # Spool only the first ``limit`` body bytes; overflow evidence is
    # discarded after detection and never published.
    if track.spool_written < track.limit:
        take = chunk[:track.limit - track.spool_written]
        if take:
            _write_all_fd(track.spool_fd, take)
            track.spool_written += len(take)


class EvidenceReader:
    """An independent, positionally independent read handle on one evidence.

    Use as a context manager or call :meth:`close`.  Every handle starts at
    byte zero; reads are sequential within one handle and different handles
    read the same immutable published body independently.
    """

    def __init__(self, gateway, track):
        self._gateway = gateway
        self._track = track
        # The published body is immutable and outlives track bookkeeping.
        self._body = track.body if track.body is not None else b''
        self.size = len(self._body)
        self.sha256 = track.sha256
        self._pos = 0
        self._delivered = 0
        self._closed = False
        self._lock = threading.Lock()

    def read(self, max_bytes=EVIDENCE_READ_DEFAULT):
        """Return at most ``max_bytes`` next body bytes; ``b''`` at EOF."""
        if type(max_bytes) is not int or not EVIDENCE_LIMIT_MIN <= max_bytes <= EVIDENCE_READ_MAX:
            raise ValueError(
                f'max_bytes must be an integer between {EVIDENCE_LIMIT_MIN} '
                f'and {EVIDENCE_READ_MAX}')
        with self._lock:
            if self._closed or self._gateway._closed:
                raise EvidenceError('closed')
            if self._pos >= len(self._body):
                return b''
            count = min(max_bytes, len(self._body) - self._pos)
            data = self._body[self._pos:self._pos + count]
            self._pos += count
            self._delivered += count
            return data

    def receipt(self):
        """The confirmation credential, available only after a full read."""
        with self._lock:
            if self._closed or self._gateway._closed:
                raise EvidenceError('closed')
            if self._delivered < self.size:
                raise EvidenceError('incomplete')
            return self._track.receipt

    def close(self):
        """End this read lease; idempotent. The evidence stays until the
        gateway is told it is archived and every handle is closed."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._gateway._reader_closed(self)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


# ---------------------------------------------------------------------------
# Supervisor side: DiagnosticGateway
# ---------------------------------------------------------------------------

class DiagnosticGateway:
    """Supervise the shared socket gateway across control-process generations.

    Parameters
    ----------
    directory:
        Existing empty directory that holds ``gateway.sock``.
    commands:
        Mapping of 1..32 exact command names to argv lists (same validation
        as ``DiagnosticBatch`` labels/commands).
    max_running:
        1..8 global concurrent diagnostics, shared by all generations.
    output_limit:
        1..65536 retained PTY tail bytes per diagnostic.
    evidence_budget:
        0..8 MiB total staging bytes billable to evidence bodies.  A submit
        may additionally carry ``evidence_limit`` (1..1 MiB) reserving that
        many bytes for one snapshot; ``0`` (default) admits no evidence
        request.  Reservations are settled to the real body length once the
        diagnostic and its PTY teardown finish, and the bytes are released
        only after confirmation and the last reader handle close.
    """

    def __init__(self, directory, commands, *, max_running=2, output_limit=4096,
                 evidence_budget=0):
        if type(max_running) is not int or not 1 <= max_running <= 8:
            raise ValueError('max_running must be an integer between 1 and 8')
        if type(output_limit) is not int or not 1 <= output_limit <= 65536:
            raise ValueError('output_limit must be an integer between 1 and 65536')
        if (type(evidence_budget) is not int
                or not 0 <= evidence_budget <= EVIDENCE_BUDGET_MAX):
            raise ValueError(
                'evidence_budget must be an integer between 0 and 8 MiB')
        if isinstance(directory, os.PathLike):
            directory = os.fspath(directory)
        if type(directory) is not str or not os.path.isdir(directory):
            raise ValueError('directory must be an existing directory path')
        table = _validate_commands(commands)

        self._directory = directory
        self.address = os.path.join(directory, GATEWAY_SOCKET_NAME)
        self._max_running = max_running
        self._output_limit = output_limit
        self._evidence_budget = evidence_budget
        self._evidence_spool_dir = os.path.join(directory, EVIDENCE_SPOOL_DIRNAME)
        # Per-instance credential secret: receipts are deterministic per
        # (request, body) but unforgeable and useless on another instance.
        self._evidence_secret = os.urandom(32)
        self._ev_reserved = 0      # limits reserved by running evidence jobs
        self._ev_used = 0          # actual bytes of retained published bodies

        self._state_lock = threading.RLock()
        self._closed = False
        self._attempts = 0
        self._gen_counter = 1          # generation 1 is the initial control
        self._generation = 1
        self._commands = table
        self._records = {}             # request_id -> _Record
        self._pending = {}            # request_id -> _Admission
        self._slots = _SlotManager(max_running, output_limit)

        self._channel = None
        self._popen = None
        self._control_pid = None

        popen, channel = self._spawn_control(table, generation=1)
        self._popen = popen
        self._channel = channel
        self._control_pid = popen.pid

    # -- public management API ------------------------------------------

    def active(self):
        """Current control process: ``{'generation': int, 'pid': int}``."""
        with self._state_lock:
            return {'generation': self._generation, 'pid': self._control_pid}

    def replace(self, commands, *, probe, timeout=2):
        """Start a candidate generation, probe it, and switch on success.

        Raises :class:`GatewayUpdateError` on any failed upgrade.  Legal
        attempts consume the next generation number even when they fail; at
        most 8 attempts are allowed after the initial generation.
        """
        if self._closed:
            raise ValueError('DiagnosticGateway is closed')
        table = _validate_commands(commands)
        probe_argv = DiagnosticBatch._validate_command(probe)
        timeout = _batch_timeout(timeout)

        with self._state_lock:
            if self._attempts >= MAX_UPGRADE_ATTEMPTS:
                raise ValueError(
                    f'at most {MAX_UPGRADE_ATTEMPTS} upgrade attempts are allowed')
            self._attempts += 1
            self._gen_counter += 1
            generation = self._gen_counter

        parent_sock, child_sock = socket.socketpair()
        candidate_popen = None
        channel = None
        try:
            try:
                child_sock.set_inheritable(True)
                argv = [sys.executable, '-B', os.path.abspath(__file__),
                        '_control', '--mgmt-fd', str(child_sock.fileno())]
                candidate_popen = subprocess.Popen(
                    argv, pass_fds=(child_sock.fileno(),), close_fds=True,
                    start_new_session=True)
            except OSError:
                parent_sock.close()
                child_sock.close()
                raise GatewayUpdateError('start_failed', None) from None

            candidate_pid = candidate_popen.pid
            child_sock.close()
            channel = _Channel(parent_sock, handler=self._handle_rpc)

            try:
                channel.call('hello', generation=generation, commands=table,
                             timeout=LIFECYCLE_TIMEOUT)
            except Exception as exc:  # candidate died during initialization
                self._discard_candidate(channel, candidate_popen, kill_group=True)
                raise GatewayUpdateError('probe_failed', candidate_pid) from exc

            probe_rpc_timeout = max(LIFECYCLE_TIMEOUT, float(timeout) + 5.0)
            try:
                verdict = channel.call(
                    'probe', timeout=probe_rpc_timeout,
                    probe=probe_argv, probe_timeout=timeout)
            except TimeoutError as exc:
                self._discard_candidate(channel, candidate_popen, kill_group=True)
                raise GatewayUpdateError('probe_timeout', candidate_pid) from exc
            except _RpcError as exc:
                self._discard_candidate(channel, candidate_popen, kill_group=True)
                raise GatewayUpdateError('probe_failed', candidate_pid) from exc

            outcome = verdict.get('outcome')
            if outcome == 'timeout':
                self._discard_candidate(channel, candidate_popen, kill_group=True)
                raise GatewayUpdateError('probe_timeout', candidate_pid)
            if outcome != 'ok':
                # 'failed' (non-zero exit / signal) or 'exec_failed'.
                self._discard_candidate(channel, candidate_popen)
                raise GatewayUpdateError('probe_failed', candidate_pid)

            return self._switch(generation, table, candidate_popen, channel)
        except GatewayUpdateError:
            raise
        except Exception as exc:  # defensive: never leave a candidate around
            if channel is not None:
                self._discard_candidate(channel, candidate_popen, kill_group=True)
            raise GatewayUpdateError('probe_failed',
                                      candidate_popen.pid if candidate_popen else None) from exc

    def close(self):
        """Idempotent: kill/reap diagnostics, probes and control processes and
        remove the socket file and every evidence staging descriptor/file."""
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            records = list(self._records.values())
            channel = self._channel
            popen = self._popen
            tracks = [record.evidence for record in records
                      if record.evidence is not None]

        # Stop evidence capture promptly; the diagnostic teardown below also
        # closes every inherited evidence write end, giving the pipes EOF.
        for track in tracks:
            track.request_stop()

        # Tear down every diagnostic through its proven group-aware job.
        for record in records:
            job = record.job
            if job.state() != DiagnosticJob.FINISHED:
                try:
                    job.cancel()
                except Exception:  # noqa: BLE001
                    pass
        teardown_deadline = time.monotonic() + 15.0
        for record in records:
            job = record.job
            remaining = max(0.0, teardown_deadline - time.monotonic())
            try:
                job.wait(timeout=min(5.0, remaining))
            except TimeoutError:
                child = getattr(job, '_child', None)
                if child is not None and child.poll() is None:
                    try:
                        child.kill()
                        child.wait(timeout=2.0)
                    except OSError:
                        pass
            except Exception:  # noqa: BLE001
                pass

        # Reap the bounded capture threads and drop all spool files/dir.
        for track in tracks:
            track.join_capture(timeout=2.0)
            track.discard_spool()
        try:
            shutil.rmtree(self._evidence_spool_dir, ignore_errors=True)
        except Exception:  # noqa: BLE001 - close must still remove the socket
            pass

        if channel is not None:
            try:
                channel.call('shutdown', timeout=3.0)
            except Exception:  # noqa: BLE001
                pass
            channel.close()
        if popen is not None:
            self._reap_popen(popen, timeout=3.0)

        try:
            if os.path.lexists(self.address):
                os.unlink(self.address)
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    # -- process helpers ------------------------------------------------

    def _spawn_control(self, table, generation):
        parent_sock, child_sock = socket.socketpair()
        try:
            child_sock.set_inheritable(True)
            argv = [sys.executable, '-B', os.path.abspath(__file__),
                    '_control', '--mgmt-fd', str(child_sock.fileno())]
            popen = subprocess.Popen(
                argv, pass_fds=(child_sock.fileno(),), close_fds=True,
                start_new_session=True)
        except BaseException:
            parent_sock.close()
            child_sock.close()
            raise
        child_sock.close()
        channel = _Channel(parent_sock, handler=self._handle_rpc)
        channel.call('hello', generation=generation, commands=table,
                     timeout=LIFECYCLE_TIMEOUT)
        channel.call('activate', address=self.address,
                     timeout=LIFECYCLE_TIMEOUT)
        return popen, channel

    @staticmethod
    def _reap_popen(popen, timeout=3.0):
        if popen is None:
            return
        if popen.poll() is None:
            try:
                popen.terminate()
                popen.wait(timeout=timeout)
                return
            except subprocess.TimeoutExpired:
                pass
            except OSError:
                pass
            try:
                popen.kill()
                popen.wait(timeout=2.0)
                return
            except subprocess.TimeoutExpired:
                pass
            except OSError:
                pass
        # Last resort: the control process is its own session/group leader.
        try:
            os.killpg(popen.pid, 9)
        except OSError:
            pass
        try:
            popen.wait(timeout=2.0)
        except (subprocess.TimeoutExpired, OSError):
            pass

    def _discard_candidate(self, channel, popen, kill_group=False):
        if channel is not None:
            channel.close()
        if popen is None:
            return
        if kill_group and popen.poll() is None:
            try:
                os.killpg(popen.pid, 9)
            except OSError:
                try:
                    popen.kill()
                except OSError:
                    pass
        self._reap_popen(popen, timeout=3.0)

    def _switch(self, generation, table, new_popen, new_channel):
        old_channel = self._channel
        old_popen = self._popen

        # Retire the old generation first: it closes/unlinks the socket and
        # drains its in-flight client connections.
        try:
            old_channel.call('shutdown', timeout=5.0)
        except Exception:  # noqa: BLE001 - force-reap below regardless
            pass
        self._reap_popen(old_popen, timeout=5.0)
        if old_channel is not None:
            old_channel.close()

        # The path must be free for the candidate's bind.
        try:
            os.unlink(self.address)
        except FileNotFoundError:
            pass
        except OSError:
            pass

        try:
            new_channel.call('activate', address=self.address,
                             timeout=LIFECYCLE_TIMEOUT)
        except Exception as exc:
            self._discard_candidate(new_channel, new_popen)
            raise GatewayUpdateError('start_failed', new_popen.pid) from exc

        with self._state_lock:
            self._commands = table
            self._generation = generation
            self._control_pid = new_popen.pid
            self._channel = new_channel
            self._popen = new_popen

        return {'generation': generation, 'pid': new_popen.pid}

    # -- RPC core (served to every active control process) ---------------

    def _handle_rpc(self, method, message):
        if method == 'lookup':
            return self._rpc_lookup(message)
        if method == 'admit':
            return self._rpc_admit(message)
        if method == 'status':
            return self._rpc_status(message)
        raise ValueError(f'unknown gateway RPC {method!r}')

    def _rpc_lookup(self, message):
        request_id = message['request_id']
        with self._state_lock:
            record = self._records.get(request_id)
            if record is None:
                return {'exists': False}
            return {'exists': True, 'name': record.name,
                    'evidence_limit': record.evidence_limit,
                    'generation': record.generation, 'pid': record.pid}

    def _rpc_status(self, message):
        request_id = message['request_id']
        with self._state_lock:
            record = self._records.get(request_id)
        if record is None:
            return {'ok': False, 'reason': 'unknown_request'}
        job = record.job
        if job.state() != DiagnosticJob.FINISHED:
            return {'ok': True, 'generation': record.generation,
                    'pid': record.pid, 'state': 'running'}
        result = job.wait(timeout=0)
        # The first finished status must already expose the evidence verdict
        # and settle the quota: finalize the capture after PTY teardown.
        if record.evidence is not None:
            try:
                self._ensure_evidence_settled(record)
            except Exception:  # noqa: BLE001 - status/terminal result stays valid
                pass
        return {
            'ok': True,
            'generation': record.generation,
            'pid': record.pid,
            'state': 'finished',
            'exit_code': result['exit_code'],
            'output_b64': base64.b64encode(result['output']).decode('ascii'),
            'dropped_bytes': result['dropped_bytes'],
        }

    # -- evidence public API (in-process archive side) -------------------

    @staticmethod
    def _validate_request_id(request_id):
        if not _valid_label(request_id):
            raise ValueError('request_id must be a string of 1 to 64 characters')

    def _make_evidence_receipt(self, request_id, sha_hex):
        message = f'{request_id}\x1f{sha_hex}'.encode('utf-8')
        return hmac.new(self._evidence_secret, message,
                        hashlib.sha256).hexdigest()

    def _ensure_evidence_settled(self, record):
        """Finalize one evidence track after its job's PTY teardown.

        Idempotent and safe to call from concurrent status/open paths.
        """
        track = record.evidence
        if track is None or track.settled:
            return
        if record.job.state() != DiagnosticJob.FINISHED:
            return
        # The capture thread finishes at pipe EOF (child exit / fd close).
        track.done.wait(timeout=EVIDENCE_SETTLE_WAIT)
        if track.settled:
            return

        body = None
        sha_hex = None
        reason = None
        cap = track.limit
        overflow = (bool(track.overflow)
                     or (track.declared is not None and track.declared > cap)
                     or track.body_count > cap)
        if track.capture_error is not None and not overflow:
            reason = 'invalid_evidence'
        elif overflow:
            reason = 'overflow'
        elif (not track.header_complete
              or track.declared != track.body_count):
            reason = 'invalid_evidence'
        else:
            try:
                with open(track.spool_path, 'rb') as handle:
                    body = handle.read()
                if len(body) != track.body_count:
                    reason = 'invalid_evidence'
                else:
                    sha_hex = hashlib.sha256(body).hexdigest()
            except OSError:
                reason = 'invalid_evidence'

        with self._state_lock:
            if track.settled:
                return
            # Convert the admission reservation into the settled charge.
            self._ev_reserved -= track.limit
            track.settled = True
            if reason is None:
                track.status = 'ok'
                track.body = body
                track.sha256 = sha_hex
                track.receipt = self._make_evidence_receipt(
                    record.request_id, sha_hex)
                self._ev_used += len(body)
            else:
                # Failed evidence refunds the whole reservation and never
                # publishes a half body.
                track.status = 'failed'
                track.reason = reason
            track.discard_spool()

    def _maybe_release_evidence_locked(self, track):
        """Release the body charge once archived and no handle remains."""
        if track.confirmed and not track.released and not track.handles:
            track.released = True
            if track.status == 'ok' and track.body is not None:
                self._ev_used -= len(track.body)
            track.body = None

    def _reader_closed(self, reader):
        with self._state_lock:
            track = reader._track
            track.handles.discard(reader)
            if not self._closed:
                self._maybe_release_evidence_locked(track)

    def open_evidence(self, request_id):
        """Open an independent sequential read handle on a settled snapshot.

        Raises :class:`EvidenceError` with ``reason`` describing every
        refusal (unknown/not-requested/pending/archived/reader_capacity or
        the terminal ``overflow``/``invalid_evidence`` verdict).
        """
        self._validate_request_id(request_id)
        with self._state_lock:
            if self._closed:
                raise EvidenceError('closed')
            record = self._records.get(request_id)
            if record is None:
                raise EvidenceError('unknown_request')
            track = record.evidence
            if track is None:
                raise EvidenceError('not_requested')

        self._ensure_evidence_settled(record)

        with self._state_lock:
            if self._closed:
                raise EvidenceError('closed')
            if not track.settled:
                raise EvidenceError('pending')
            if track.status == 'failed':
                raise EvidenceError(track.reason)
            if track.confirmed:
                raise EvidenceError('archived')
            if len(track.handles) >= EVIDENCE_MAX_READERS:
                raise EvidenceError('reader_capacity')
            reader = EvidenceReader(self, track)
            track.handles.add(reader)
            return reader

    def confirm_evidence(self, request_id, receipt):
        """Confirm archiving with a receipt from a complete read.

        First valid confirmation returns ``True`` and blocks new opens;
        re-presenting the same credential returns ``False``.  A mismatch
        raises :class:`EvidenceError('invalid_receipt')`.
        """
        self._validate_request_id(request_id)
        if not isinstance(receipt, str) or not (1 <= len(receipt) <= 128):
            raise EvidenceError('invalid_receipt')
        with self._state_lock:
            if self._closed:
                raise EvidenceError('closed')
            record = self._records.get(request_id)
            if record is None:
                raise EvidenceError('unknown_request')
            track = record.evidence
            if track is None or not track.settled or track.status != 'ok':
                raise EvidenceError('invalid_receipt')
            expected = track.receipt
            if track.confirmed:
                if hmac.compare_digest(receipt, expected):
                    return False
                raise EvidenceError('invalid_receipt')
            if not hmac.compare_digest(receipt, expected):
                raise EvidenceError('invalid_receipt')
            track.confirmed = True
            self._maybe_release_evidence_locked(track)
            return True

    def _rpc_admit(self, message):
        request_id = message['request_id']
        name = message['name']
        generation = message['generation']
        evidence_limit = message.get('evidence_limit')
        track = None

        if evidence_limit is not None and not _valid_evidence_limit(evidence_limit):
            return {'ok': False, 'reason': 'invalid_request'}

        with self._state_lock:
            record = self._records.get(request_id)
            if record is not None:
                if (record.name == name
                        and record.evidence_limit == evidence_limit):
                    return {'ok': True, 'generation': record.generation,
                            'pid': record.pid}
                return {'ok': False, 'reason': 'id_conflict'}

            admission = self._pending.get(request_id)
            if admission is not None:
                # A concurrent submit with the same id is already starting.
                if (admission.name != name
                        or admission.evidence_limit != evidence_limit):
                    return {'ok': False, 'reason': 'id_conflict'}
                waiter = admission
                created = False
            else:
                if len(self._records) >= MAX_RECORDS:
                    return {'ok': False, 'reason': 'capacity'}
                with self._slots._cond:
                    if self._slots._active_count >= self._max_running:
                        return {'ok': False, 'reason': 'busy'}
                    argv = self._commands.get(name)
                    if argv is None or generation != self._generation:
                        return {'ok': False, 'reason': 'unknown_name'}
                    if evidence_limit is not None:
                        # Evidence quota is checked after name/record/slot
                        # checks and before the command is started.  The
                        # decision is serialized by the state lock, so
                        # concurrent submits cannot over-commit the budget.
                        if (self._ev_reserved + self._ev_used
                                + evidence_limit > self._evidence_budget):
                            return {'ok': False,
                                    'reason': 'evidence_capacity'}
                        self._ev_reserved += evidence_limit
                        track = _EvidenceTrack(request_id, evidence_limit)
                        try:
                            track.open_staging(self._evidence_spool_dir)
                        except OSError:
                            self._ev_reserved -= evidence_limit
                            track.request_stop()
                            track.discard_spool()
                            return {'ok': False, 'reason': 'start_failed'}
                        pass_fds = (track.write_fd,)
                        env_extra = {
                            EVIDENCE_FD_ENV: str(track.write_fd)}
                    else:
                        pass_fds = ()
                        env_extra = None
                    job = DiagnosticJob(
                        self._slots, request_id, request_id,
                        list(argv), rows=24, columns=80,
                        pass_fds=pass_fds, env_extra=env_extra)
                    admission = _Admission(name, evidence_limit)
                    admission.track = track
                    self._pending[request_id] = admission
                    self._slots._active[request_id] = job
                    self._slots._active_count += 1
                waiter = None
                created = True

        if not created:
            response = waiter.wait(timeout=RPC_TIMEOUT)
            return response if response is not None else {
                'ok': False, 'reason': 'busy'}

        if track is not None:
            track.start_capture()
        started = False
        try:
            started = job._start()
        except Exception:  # noqa: BLE001 - PTY/thread exhaustion must not strand a slot
            started = False
        finally:
            # The parent keeps its own copy of the evidence write end; close
            # it so the capture side observes EOF when the child exits.
            if track is not None and track.write_fd >= 0:
                try:
                    os.close(track.write_fd)
                except OSError:
                    pass
                track.write_fd = -1
        if not started:
            with self._state_lock:
                self._pending.pop(request_id, None)
            with self._slots._cond:
                if self._slots._active.pop(request_id, None) is not None:
                    self._slots._active_count -= 1
            if track is not None:
                # Start failure withdraws the evidence reservation entirely.
                track.request_stop()
                track.join_capture(timeout=2.0)
                track.discard_spool()
                with self._state_lock:
                    self._ev_reserved -= track.limit
            response = {'ok': False, 'reason': 'start_failed'}
            admission.settle(response)
            return response

        record = _Record(request_id, name, evidence_limit, generation, job,
                         job._child.pid, evidence=track)
        receipt = {'ok': True, 'generation': generation, 'pid': record.pid}
        with self._state_lock:
            self._records[request_id] = record
            self._pending.pop(request_id, None)
        admission.settle(receipt)
        return receipt


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == '_control':
        mgmt_fd = None
        rest = arguments[1:]
        for index, item in enumerate(rest):
            if item == '--mgmt-fd' and index + 1 < len(rest):
                mgmt_fd = int(rest[index + 1])
        if mgmt_fd is None:
            print('terminal_gateway _control: missing --mgmt-fd', file=sys.stderr)
            return 2
        _control_main(mgmt_fd)
        return 0
    print('usage: python terminal_gateway.py _control --mgmt-fd <fd>',
          file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
