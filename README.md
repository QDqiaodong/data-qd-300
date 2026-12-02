# Local POSIX terminal sessions

`TerminalSession` starts a trusted local command with stdin, stdout and stderr attached to a real POSIX pseudoterminal in raw mode. `resize(rows, columns)` updates the device window size visible to the child. `write` supplies bytes, `read` distinguishes an idle timeout from end-of-stream, and `wait` reports the child exit status. A caller can still drain kernel-buffered output after exit; sending new bytes to an exited child fails. Use the context manager to close descriptors and reap the direct child.

Use one caller per session. Reads may split records, and a timed-out write can deliver a prefix. This adapter supplies a terminal device for stdio and window-size queries. It does not establish controlling-terminal job control or manage descendants. Output is available while the session remains open and depends on the kernel PTY buffer.

## Run locally

Python 3.9+ with the standard library on a POSIX system providing `/dev/ptmx` or the platform equivalent. The demo starts an included synthetic worker that checks its terminal and reports its actual viewport.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

Expected demonstration output:

```text
ready=24x80 resized=40x100 final_output=drained exit=0 post_exit_input=rejected
```
