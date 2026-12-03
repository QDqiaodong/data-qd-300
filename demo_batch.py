"""Minimal DiagnosticBatch example: concurrent trusted local diagnostics.

Run with: python3 -B demo_batch.py

Shows the three possible outcomes:
  * exited       - the root command ran; its real exit value is preserved
  * start_failed - the argv could not be executed; the slot is released
  * cancelled    - an accepted cancellation (a natural root exit value is
                   still reported when the root had already exited)
"""
import sys
import time

from terminal_session import DiagnosticBatch

PY = sys.executable


def main():
    # Two global PTY/device slots; keep the last 2048 output bytes per job.
    with DiagnosticBatch(max_active=2, output_limit=2048) as batch:
        # A command whose binary does not exist: reported, never raised, and
        # its slot is released so the next pump job can start.
        broken = batch.submit(
            'pump-bad', 'pump',
            ['/nonexistent/diagnostic-tool', '--flag'])

        # A healthy diagnostic on another device, taking the second slot.
        ok = batch.submit(
            'fan-check', 'fan',
            [PY, '-B', '-c', 'print("fan nominal"); raise SystemExit(0)'])

        # Waits for the pump because pump-bad briefly holds its target.
        queued = batch.submit(
            'pump-later', 'pump',
            [PY, '-B', '-c', 'print("pump rechecked")'])

        # A long-running check that we cancel before it finishes.
        slow = batch.submit(
            'pump-soak', 'pump',
            [PY, '-B', '-c', 'import time; time.sleep(30)'])

        for job in (broken, ok):
            result = job.wait(timeout=5)
            print(f'{job.job_id}: outcome={result["outcome"]} '
                  f'exit_code={result["exit_code"]} output={result["output"]!r}')

        # The start failure released the pump, so pump-later runs on its own.
        later = queued.wait(timeout=5)
        print(f'{queued.job_id}: outcome={later["outcome"]} '
              f'output={later["output"]!r}')

        # Once pump-later finishes, the soak starts and we cancel it.
        deadline = time.monotonic() + 5
        while slow.state() == 'queued' and time.monotonic() < deadline:
            time.sleep(0.05)
        print(f'cancel accepted: {slow.cancel()}')
        print(f'cancel again:    {slow.cancel()}')
        cancelled = slow.wait(timeout=5)
        print(f'{slow.job_id}: outcome={cancelled["outcome"]} '
              f'exit_code={cancelled["exit_code"]}')

    # Handles stay readable after close(); repeated waits return equal dicts.
    snapshot = ok.wait(timeout=0)
    snapshot['output'] = b'tampered copy does not affect other waiters'
    print('after close, still readable:', ok.wait(timeout=0)['outcome'])


if __name__ == '__main__':
    main()
