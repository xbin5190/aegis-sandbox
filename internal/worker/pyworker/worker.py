#!/usr/bin/env python3
"""aegis-sandbox persistent Python Stateful Worker.

Zero external dependencies (Python 3 stdlib only). Communicates with the Go
control plane over a length-prefixed JSON Unix Domain Socket:
  [4-byte big-endian uint32 payload length][UTF-8 JSON payload]

Supported ops: ping, upload, exec, reset, shutdown.
"""

from __future__ import annotations

import argparse
import base64
import gc
import io
import json
import mimetypes
import os
import pathlib
import resource
import shutil
import socket
import struct
import sys
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

MAX_FRAME_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_CHARS = 1024 * 1024  # 1 MiB cap per stream to guard IPC frame limit
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 10 * 1024 * 1024

EXTRA_MIME_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
    ".csv": "text/csv",
    ".json": "application/json",
    ".txt": "text/plain",
    ".html": "text/html",
    ".pdf": "application/pdf",
}


def _recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed by peer")
        buf.extend(chunk)
    return bytes(buf)


def _read_frame(conn: socket.socket) -> Dict[str, Any]:
    hdr = _recv_exact(conn, 4)
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"invalid frame length: {length}")
    raw = _recv_exact(conn, length)
    return json.loads(raw.decode("utf-8"))


def _write_frame(conn: socket.socket, obj: Dict[str, Any]) -> None:
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"outgoing frame exceeds limit: {len(payload)}")
    conn.sendall(struct.pack(">I", len(payload)) + payload)


def _safe_rel_path(workdir: pathlib.Path, rel_path: str) -> pathlib.Path:
    if not rel_path or "\x00" in rel_path or "\\" in rel_path or rel_path.startswith("/"):
        raise ValueError(f"invalid relative path: {rel_path!r}")
    parts = pathlib.PurePosixPath(rel_path).parts
    if not parts or any(p in ("..", ".") for p in parts):
        raise ValueError(f"path traversal rejected: {rel_path!r}")
    base = workdir.resolve()
    target = (base / pathlib.Path(*parts)).resolve()
    if target == base or not target.is_relative_to(base):
        raise ValueError(f"resolved path escapes workdir: {rel_path!r}")
    return target


def _write_files(workdir: pathlib.Path, files: List[Dict[str, Any]]) -> None:
    for item in files:
        rel = item.get("path", "")
        b64 = item.get("content_base64", "")
        target = _safe_rel_path(workdir, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        data = base64.b64decode(b64.encode("ascii")) if b64 else b""
        target.write_bytes(data)


def _snapshot_workdir(workdir: pathlib.Path) -> Dict[str, Tuple[int, int]]:
    snap: Dict[str, Tuple[int, int]] = {}
    base = workdir.resolve()
    for root, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        root_path = pathlib.Path(root)
        for fname in files:
            if fname.startswith("."):
                continue
            fpath = root_path / fname
            if fpath.is_symlink():
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue
            rel = fpath.relative_to(base).as_posix()
            snap[rel] = (st.st_mtime_ns, st.st_size)
    return snap


def _guess_mime(path_str: str) -> str:
    ext = pathlib.Path(path_str).suffix.lower()
    if ext in EXTRA_MIME_TYPES:
        return EXTRA_MIME_TYPES[ext]
    guessed, _ = mimetypes.guess_type(path_str)
    return guessed or "application/octet-stream"


def _collect_artifacts(
    workdir: pathlib.Path,
    before: Dict[str, Tuple[int, int]],
) -> List[Dict[str, Any]]:
    artifacts: List[Dict[str, Any]] = []
    total_bytes = 0
    base = workdir.resolve()

    for root, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        root_path = pathlib.Path(root)
        for fname in sorted(files):
            if fname.startswith("."):
                continue
            fpath = root_path / fname
            if fpath.is_symlink():
                continue
            try:
                resolved = fpath.resolve()
                if not resolved.is_relative_to(base):
                    continue
                st = resolved.stat()
            except OSError:
                continue
            rel = resolved.relative_to(base).as_posix()
            prev = before.get(rel)
            if prev is not None and prev == (st.st_mtime_ns, st.st_size):
                continue
            if st.st_size > MAX_ARTIFACT_BYTES:
                continue
            if total_bytes + st.st_size > MAX_TOTAL_ARTIFACT_BYTES:
                continue
            try:
                raw = resolved.read_bytes()
            except OSError:
                continue
            total_bytes += len(raw)
            artifacts.append(
                {
                    "name": rel,
                    "mime": _guess_mime(rel),
                    "size_bytes": len(raw),
                    "content_base64": base64.b64encode(raw).decode("ascii"),
                }
            )
    return artifacts


def _clear_workdir(workdir: pathlib.Path) -> None:
    if not workdir.exists():
        workdir.mkdir(parents=True, exist_ok=True)
        return
    for entry in list(workdir.iterdir()):
        try:
            if entry.is_symlink() or entry.is_file():
                entry.unlink()
            elif entry.is_dir():
                shutil.rmtree(entry)
        except OSError:
            pass


def _memory_peak_mb() -> float:
    # On Linux, ru_maxrss is in KiB.
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(rss_kb / 1024.0, 2)


class _StreamCapture(io.TextIOBase):
    """Captures stdout/stderr into a bounded buffer and optionally streams chunks."""

    def __init__(
        self,
        stream_name: str,
        req_id: str,
        conn: socket.socket,
        enable_stream: bool,
    ) -> None:
        self._stream_name = stream_name
        self._req_id = req_id
        self._conn = conn
        self._enable_stream = enable_stream
        self._parts: List[str] = []
        self._total_chars = 0
        self._truncated = False

    def writable(self) -> bool:
        return True

    def write(self, s: str) -> int:
        if not isinstance(s, str):
            s = str(s)
        if not s:
            return 0
        orig_len = len(s)
        remaining = MAX_OUTPUT_CHARS - self._total_chars
        if remaining > 0:
            to_store = s[:remaining]
            self._parts.append(to_store)
            self._total_chars += len(to_store)
            if self._enable_stream and to_store:
                _write_frame(
                    self._conn,
                    {
                        "id": self._req_id,
                        "kind": "chunk",
                        "stream": self._stream_name,
                        "data": to_store,
                    },
                )
            if len(to_store) < orig_len and not self._truncated:
                self._truncated = True
                note = "\n[aegis-sandbox: output truncated at 1 MiB limit]\n"
                self._parts.append(note)
        return orig_len

    def flush(self) -> None:
        return None

    def getvalue(self) -> str:
        return "".join(self._parts)


def _new_user_globals() -> Dict[str, Any]:
    return {
        "__name__": "__main__",
        "__builtins__": __builtins__,
    }


def _run_worker(sock_path: str, workdir: pathlib.Path) -> int:
    os.environ.setdefault("MPLBACKEND", "Agg")
    os.environ.setdefault("MPLCONFIGDIR", "/tmp/.mplconfig")

    workdir.mkdir(parents=True, exist_ok=True)
    os.chdir(workdir)

    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.connect(sock_path)

    user_globals = _new_user_globals()

    try:
        while True:
            try:
                req = _read_frame(conn)
            except EOFError:
                return 0

            req_id = str(req.get("id", ""))
            op = str(req.get("op", ""))

            if op == "ping":
                _write_frame(
                    conn,
                    {
                        "id": req_id,
                        "kind": "response",
                        "ok": True,
                        "op": "ping",
                        "worker_pid": os.getpid(),
                    },
                )
                continue

            if op == "upload":
                try:
                    _write_files(workdir, req.get("files") or [])
                    _write_frame(
                        conn,
                        {
                            "id": req_id,
                            "kind": "response",
                            "ok": True,
                            "op": "upload",
                        },
                    )
                except Exception as exc:
                    _write_frame(
                        conn,
                        {
                            "id": req_id,
                            "kind": "response",
                            "ok": False,
                            "op": "upload",
                            "exit_code": 1,
                            "error": str(exc),
                        },
                    )
                continue

            if op == "reset":
                try:
                    user_globals = _new_user_globals()
                    os.chdir(workdir)
                    _clear_workdir(workdir)
                    gc.collect()
                    _write_frame(
                        conn,
                        {
                            "id": req_id,
                            "kind": "response",
                            "ok": True,
                            "op": "reset",
                        },
                    )
                except Exception as exc:
                    _write_frame(
                        conn,
                        {
                            "id": req_id,
                            "kind": "response",
                            "ok": False,
                            "op": "reset",
                            "exit_code": 1,
                            "error": str(exc),
                        },
                    )
                continue

            if op == "shutdown":
                _write_frame(
                    conn,
                    {
                        "id": req_id,
                        "kind": "response",
                        "ok": True,
                        "op": "shutdown",
                    },
                )
                return 0

            if op == "exec":
                code = req.get("code", "")
                inline_files = req.get("files") or []
                enable_stream = bool(req.get("stream", False))

                t0 = time.perf_counter()
                out_cap = _StreamCapture("stdout", req_id, conn, enable_stream)
                err_cap = _StreamCapture("stderr", req_id, conn, enable_stream)

                ok = True
                exit_code = 0
                err_msg = ""
                artifacts: List[Dict[str, Any]] = []

                orig_stdout, orig_stderr = sys.stdout, sys.stderr
                try:
                    if inline_files:
                        _write_files(workdir, inline_files)
                    before_snap = _snapshot_workdir(workdir)

                    sys.stdout = out_cap
                    sys.stderr = err_cap
                    try:
                        compiled = compile(code, "<sandbox>", "exec")
                        exec(compiled, user_globals, user_globals)
                    except SystemExit as se:
                        if isinstance(se.code, int):
                            exit_code = se.code
                        elif se.code is None:
                            exit_code = 0
                        else:
                            exit_code = 1
                            err_cap.write(f"{se.code}\n")
                        ok = exit_code == 0
                        if not ok:
                            err_msg = f"SystemExit({exit_code})"
                    except BaseException as exc:
                        ok = False
                        exit_code = 1
                        err_msg = f"{type(exc).__name__}: {exc}"
                        tb_text = traceback.format_exc()
                        err_cap.write(tb_text)
                    finally:
                        sys.stdout = orig_stdout
                        sys.stderr = orig_stderr

                    artifacts = _collect_artifacts(workdir, before_snap)
                except Exception as exc:
                    sys.stdout = orig_stdout
                    sys.stderr = orig_stderr
                    ok = False
                    exit_code = 1
                    err_msg = str(exc)
                    err_cap.write(traceback.format_exc())

                exec_ms = int((time.perf_counter() - t0) * 1000)
                _write_frame(
                    conn,
                    {
                        "id": req_id,
                        "kind": "response",
                        "ok": ok,
                        "op": "exec",
                        "exit_code": exit_code,
                        "stdout": out_cap.getvalue(),
                        "stderr": err_cap.getvalue(),
                        "artifacts": artifacts,
                        "exec_ms": exec_ms,
                        "memory_peak_mb": _memory_peak_mb(),
                        "error": err_msg,
                    },
                )
                continue

            _write_frame(
                conn,
                {
                    "id": req_id,
                    "kind": "response",
                    "ok": False,
                    "op": op,
                    "exit_code": 1,
                    "error": f"unknown op: {op}",
                },
            )
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description="aegis-sandbox Python Stateful Worker")
    parser.add_argument("--sock", required=True, help="Unix Domain Socket path")
    parser.add_argument("--workdir", default="/work", help="Sandbox working directory")
    args = parser.parse_args()
    return _run_worker(args.sock, pathlib.Path(args.workdir))


if __name__ == "__main__":
    raise SystemExit(main())
