"""Runnable DiagnosticBatch.submit_crosscheck example.

Run with: python3 -B demo_crosscheck.py

A crosscheck compares a primary and an independent witness report of the same
device, taken from one continuous device occupation. Each report is a stream of
5-byte records (little-endian address + status byte). When the two valid
reports disagree, one verify command is run on the smallest differing address
before any ordinary diagnostic may change the device.

The three outcomes shown here:
  * mismatch  -> a real difference, plus the verify result for that channel
  * match     -> identical reports; the verify never runs
  * indeterminate -> one side failed or produced an invalid report
"""
import json
import os
import sys
import tempfile

from terminal_session import DiagnosticBatch

PY = sys.executable
WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      'crosscheck_worker.py')


def write_report_spec(path, channels, states, order, *, error=None):
    spec = {
        'channels': channels,
        'records': [[address, states[address]] for address in order],
        'chunk_size': 3,                 # writes deliberately split records
    }
    if error:
        spec['error'] = error
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(spec, handle)


def sample_argv(spec_path):
    return [PY, '-B', WORKER, 'sample', spec_path]


def main():
    workdir = tempfile.mkdtemp(prefix='crosscheck-demo-')
    scratch = tempfile.mkdtemp(prefix='scratch-', dir=workdir)
    channels = 8

    # The shared "device": a state file the verify stage snapshots.
    device = os.path.join(workdir, 'device.json')
    primary_states = [0, 1, 0, 1, 1, 0, 1, 0]
    with open(device, 'w', encoding='utf-8') as handle:
        json.dump(primary_states, handle)
    verify_log = os.path.join(workdir, 'verify.log')
    verify_argv = [PY, '-B', WORKER, 'verify', device, verify_log]

    def spec(name, states, order, **kw):
        path = os.path.join(workdir, name)
        write_report_spec(path, channels, states, order, **kw)
        return path

    with DiagnosticBatch(max_active=2, output_limit=2048) as batch:
        # 1) A real mismatch: witness flips channels 2 and 5 (same number of
        #    1-states), addresses reported in a different order.
        witness_states = list(primary_states)
        witness_states[2] ^= 1
        witness_states[5] ^= 1
        mismatch = batch.submit_crosscheck(
            'mismatch-check', 'rack-a', channels,
            sample_argv(spec('p1.json', primary_states, list(range(channels)))),
            sample_argv(spec('w1.json', witness_states,
                             list(reversed(range(channels))))),
            verify_argv,
            scratch_dir=scratch)
        result = mismatch.wait(timeout=10)
        print('mismatch ->', result['verdict'], 'reason=', result['reason'],
              'channel=', result['channel'])
        print('  verify saw:',
              open(verify_log, encoding='utf-8').read().strip())

        # 2) Identical values, different report order: match, no verify run.
        match_log = os.path.join(workdir, 'match-verify.log')
        match = batch.submit_crosscheck(
            'match-check', 'rack-b', channels,
            sample_argv(spec('p2.json', primary_states, list(range(channels)))),
            sample_argv(spec('w2.json', primary_states,
                             list(reversed(range(channels))))),
            [PY, '-B', WORKER, 'verify', device, match_log],
            scratch_dir=scratch)
        result = match.wait(timeout=10)
        print('match    ->', result['verdict'], 'reason=', result['reason'],
              'channel=', result['channel'],
              'verify ran?', os.path.exists(match_log))

        # 3) A corrupt witness report (illegal status byte): indeterminate;
        #    the stage's real process/PTY result is still retained, and no
        #    verify is attempted from a half-valid comparison.
        invalid = batch.submit_crosscheck(
            'invalid-check', 'rack-c', channels,
            sample_argv(spec('p3.json', primary_states, list(range(channels)))),
            sample_argv(spec('w3.json', primary_states,
                             list(reversed(range(channels))),
                             error='bad_status')),
            verify_argv,
            scratch_dir=scratch)
        result = invalid.wait(timeout=10)
        print('invalid  ->', result['verdict'], 'reason=', result['reason'],
              'channel=', result['channel'])
        print('  witness real stage result:',
              result['witness']['outcome'], 'exit',
              result['witness']['exit_code'])

    # Every crosscheck cleans its own scratch before the result is returned.
    leftover = []
    for root, dirs, files in os.walk(scratch):
        leftover.extend(dirs)
        leftover.extend(files)
    print('scratch left behind after close:', leftover)


if __name__ == '__main__':
    main()
