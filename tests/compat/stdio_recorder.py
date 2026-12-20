"""Transparent stdio recorder used to capture real MCP client transcripts.

Usage: python stdio_recorder.py <record.jsonl> -- <command> [args...]

Starts <command>, copies this process's stdin to the command's stdin and the command's
stdout to this process's stdout byte for byte, and appends every complete LF-terminated
line to <record.jsonl> as ``{"dir": "c2p" | "p2c", "line": "<text without LF>"}``. The
command's stderr is inherited. Nothing is parsed or modified on the wire; a frame that
is not valid UTF-8 is recorded with ``"undecodable": true`` and its hex bytes.

Development tool only (not shipped in the wheel). Standard library only.
"""

from __future__ import annotations

import contextlib
import json
import subprocess  # nosec B404 - developer tool that launches the command it is given
import sys
import threading
from typing import BinaryIO


def _pump(src: BinaryIO, dst: BinaryIO, direction: str, log: list[dict[str, object]], lock: threading.Lock) -> None:
    pending = b""
    while True:
        chunk = src.read1(65536) if hasattr(src, "read1") else src.read(65536)
        if not chunk:
            break
        dst.write(chunk)
        dst.flush()
        pending += chunk
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            entry: dict[str, object] = {"dir": direction}
            try:
                entry["line"] = line.decode("utf-8")
            except UnicodeDecodeError:
                entry["undecodable"] = True
                entry["hex"] = line.hex()
            with lock:
                log.append(entry)
    if pending:
        with lock:
            log.append({"dir": direction, "unterminated_hex": pending.hex()})
    with contextlib.suppress(OSError):
        dst.close()


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] != "--":
        sys.stderr.write("usage: stdio_recorder.py <record.jsonl> -- <command> [args...]\n")
        return 2
    record_path, command = argv[0], argv[2:]
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)  # nosec B603
    assert child.stdin is not None and child.stdout is not None
    log: list[dict[str, object]] = []
    lock = threading.Lock()
    c2p = threading.Thread(target=_pump, args=(sys.stdin.buffer, child.stdin, "c2p", log, lock), daemon=True)
    p2c = threading.Thread(target=_pump, args=(child.stdout, sys.stdout.buffer, "p2c", log, lock), daemon=True)
    c2p.start()
    p2c.start()
    p2c.join()
    returncode = child.wait()
    # The client may still hold stdin open; do not wait for the c2p pump.
    with lock, open(record_path, "w", encoding="utf-8", newline="\n") as fh:
        for entry in log:
            fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    return returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
