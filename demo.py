import sys
from pathlib import Path

from terminal_session import TerminalSession


WORKER = [sys.executable, '-B', str(Path(__file__).with_name('fixture_worker.py'))]


def read_to_end(session, marker=b''):
    output = bytearray()
    while True:
        part = session.read()
        if not part:
            return bytes(output)
        output.extend(part)
        if marker and output.endswith(marker):
            return bytes(output)


def exercise():
    with TerminalSession(WORKER) as session:
        ready = read_to_end(session, b'\n')
        session.resize(40, 100)
        session.write(b'viewport\n')
        status = session.wait()
        last_output = read_to_end(session)
        try:
            session.write(b'after exit\n')
        except BrokenPipeError:
            return ready, last_output, status
    raise AssertionError('input to exited terminal unexpectedly accepted')


EXPECTED = (b'ready=24x80\n', b'viewport=40x100\n', 0)

if __name__ == '__main__':
    assert exercise() == EXPECTED
    print('ready=24x80 resized=40x100 final_output=drained exit=0 post_exit_input=rejected')
