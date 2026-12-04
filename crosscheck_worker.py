"""Controlled worker for DiagnosticBatch.submit_crosscheck acceptance tests.

Trusted local argv only; every synchronisation side channel uses argv-named
files so the captured PTY stream stays deterministic.

Modes:
  sample <spec.json>
      Write a 5-byte-record report to the DIAGNOSTIC_SAMPLE_FD descriptor.
      The spec JSON file describes the records, the write chunking (so write
      boundaries deliberately do not align with records), optional PTY output,
      an optional non-zero exit code and optional file gates used to park the
      process at precise points.
  verify <state_file> <log_file>
      Read DIAGNOSTIC_MISMATCH_CHANNEL, snapshot the shared device state file
      and append one line per invocation to the log.
  mutate <state_file> <address> <value>
      Change one device-state file entry: the ordinary diagnostic that is
      allowed to touch the device only once the crosscheck has finished.
"""
import json
import os
import sys
import time


def _wait_for(path):
    while not os.path.exists(path):
        time.sleep(0.02)


def _record(address, status):
    return int(address).to_bytes(4, 'little') + bytes((int(status),))


def _write_report(fd, blob, chunk_size):
    view = memoryview(blob)
    pos = 0
    size = len(view)
    while pos < size:
        count = min(chunk_size, size - pos)
        os.write(fd, view[pos:pos + count])
        pos += count


def sample(spec_path):
    with open(spec_path, 'r', encoding='utf-8') as handle:
        spec = json.load(handle)
    fd = int(os.environ['DIAGNOSTIC_SAMPLE_FD'])
    blob = b''.join(_record(item[0], item[1]) for item in spec['records'])

    if spec.get('error') == 'truncate':
        blob = blob[:-2]
    elif spec.get('error') == 'extra':
        blob += b'\x00'
    elif spec.get('error') == 'bad_status':
        address, _status = spec['records'][0]
        blob = _record(address, 7) + blob[5:]
    elif spec.get('error') == 'out_of_range':
        address = spec['channels']
        blob = _record(address, 0) + blob[5:]

    chunk_size = int(spec.get('chunk_size', 7))
    if spec.get('pid_file'):
        with open(spec['pid_file'], 'w', encoding='utf-8') as handle:
            handle.write(str(os.getpid()))
    if spec.get('gate_before_write'):
        _wait_for(spec['gate_before_write'])
    mid_gate = spec.get('gate_mid_write')
    if mid_gate:
        # Write the first half (channel still open), park until released,
        # then finish the report. Lets a test cancel while the report is
        # demonstrably incomplete and the descriptor is still held.
        halfway = len(blob) // 2
        halfway -= halfway % 5
        _write_report(fd, blob[:halfway], chunk_size)
        _wait_for(mid_gate)
        _write_report(fd, blob[halfway:], chunk_size)
    else:
        _write_report(fd, blob, chunk_size)

    # Closing the report channel ends the report even though the program
    # keeps running and may continue to use the PTY.
    if spec.get('close_fd', True):
        os.close(fd)
    if spec.get('gate_after_close'):
        # Both gates are released by creating the named file, so a gate can
        # never fire before the test reaches the point it is guarding.
        _wait_for(spec['gate_after_close'])

    output = spec.get('pty_output')
    if output:
        sys.stdout.write(output)
        sys.stdout.flush()
    return int(spec.get('exit_code', 0))


def verify(state_file, log_file):
    channel = os.environ.get('DIAGNOSTIC_MISMATCH_CHANNEL', '<missing>')
    if channel == '<missing>':
        state = '<no-env>'
    else:
        try:
            with open(state_file, 'r', encoding='utf-8') as handle:
                states = json.load(handle)
            # Accept both a list indexed by channel and a channel->state map.
            state = str(states[int(channel)] if isinstance(states, list)
                        else states.get(int(channel)))
        except (OSError, ValueError):
            state = '<unreadable>'
    with open(log_file, 'a', encoding='utf-8') as handle:
        handle.write(f'pid={os.getpid()} channel={channel} state={state}\n')
    sys.stdout.write(f'verify channel={channel}\n')
    sys.stdout.flush()
    return 0


def mutate(state_file, address, value):
    with open(state_file, 'r', encoding='utf-8') as handle:
        states = json.load(handle)
    states[int(address)] = int(value)
    with open(state_file, 'w', encoding='utf-8') as handle:
        json.dump(states, handle)
    sys.stdout.write(f'mutated {address} -> {value}\n')
    sys.stdout.flush()
    return 0


def main():
    mode = sys.argv[1]
    if mode == 'sample':
        raise SystemExit(sample(sys.argv[2]))
    if mode == 'verify':
        raise SystemExit(verify(sys.argv[2], sys.argv[3]))
    if mode == 'mutate':
        raise SystemExit(mutate(sys.argv[2], sys.argv[3], sys.argv[4]))
    raise SystemExit(f'unknown mode {mode}')


if __name__ == '__main__':
    main()
