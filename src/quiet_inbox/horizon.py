"""Experimental, best effort shadow scoring. No decisions or mailbox access."""
from __future__ import annotations

import hashlib
import json
import os
import queue
import socket
import stat
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path

from .config import Config
from .files import ensure_private_dir


class Worker:
    """Reuse a local model across requests, killing it on any protocol failure."""

    def __init__(self, directory: Path):
        self.directory = directory
        self.process = None
        self.channel = None

    def _start(self):
        parent, child = socket.socketpair()
        self.channel = parent
        with child:
            self.process = subprocess.Popen(
                [sys.executable, "-I", str(Path(__file__).with_name("horizon_worker.py")), str(self.directory)],
                stdin=child, stdout=child, stderr=subprocess.DEVNULL,
            )

    def score(self, text: str, timeout: float) -> float:
        deadline = time.monotonic() + timeout
        if self.process is None:
            self._start()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.channel.settimeout(remaining)
        self.channel.sendall((json.dumps(text) + "\n").encode("ascii"))
        reply = bytearray()
        while not reply.endswith(b"\n"):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            self.channel.settimeout(remaining)
            chunk = self.channel.recv(64)
            if not chunk or len(reply) + len(chunk) > 64:
                raise ValueError("invalid worker reply")
            reply.extend(chunk)
        score = json.loads(reply)
        if type(score) not in (int, float) or not 0 <= score <= 1:
            raise ValueError("invalid worker score")
        return float(score)

    def close(self):
        if self.channel is not None:
            self.channel.close()
            self.channel = None
        if self.process is not None:
            with suppress(OSError, subprocess.TimeoutExpired):
                self.process.kill()
                self.process.wait(timeout=1)
            self.process = None


def _append(path: Path, event: dict):
    ensure_private_dir(path.parent)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(event, allow_nan=False) + "\n").encode("ascii"))
    finally:
        os.close(fd)


class Shadow:
    """A bounded queue and circuit breaker scoped to one triage pass."""

    def __init__(self, cfg: Config):
        self.options = cfg.horizon
        self.log_file = cfg.resolve(self.options.log_file)
        self.worker = Worker(cfg.resolve(self.options.model_dir))
        self.pending = queue.Queue(maxsize=self.options.queue_size)
        self.done = threading.Event()
        self.stop = threading.Event()
        self.failures = 0
        self.paused_until = 0.0
        self.thread = None

    def submit(self, msg):
        if not self.options.enabled or not self.options.model_dir.strip() or self.done.is_set():
            return
        try:
            if time.monotonic() < self.paused_until:
                return
            if self.thread is None:
                self.thread = threading.Thread(target=self._consume, daemon=True)
                self.thread.start()
            key = hashlib.sha256(msg.id.encode("utf-8")).hexdigest()
            text = msg.subject[:512] + "\n" + (msg.body_text or msg.snippet)[:16000]
            self.pending.put_nowait((key, text))
        except Exception:
            # A full queue, malformed message or unavailable thread is harmless.
            return

    def _observe(self, key, text):
        start = time.monotonic()
        if start < self.paused_until:
            return
        event = {"timestamp": time.time(), "msg_id_hash": key}
        try:
            score = self.worker.score(text, self.options.timeout_seconds)
            event.update(status="ok", score=score, label="injection" if score >= 0.5 else "clean")
            self.failures = 0
        except Exception as exc:
            event["status"] = "timeout" if isinstance(exc, (TimeoutError, socket.timeout)) else "unavailable"
            self.failures += 1
            if self.failures >= self.options.failure_limit:
                self.paused_until = time.monotonic() + self.options.pause_seconds
                self.failures = 0
            self.worker.close()
        event["latency_ms"] = round((time.monotonic() - start) * 1000, 2)
        try:
            _append(self.log_file, event)
        except (OSError, ValueError, RuntimeError):
            pass

    def _consume(self):
        try:
            while not self.stop.is_set() and (not self.done.is_set() or not self.pending.empty()):
                try:
                    item = self.pending.get(timeout=0.05)
                except queue.Empty:
                    continue
                self._observe(*item)
        finally:
            self.worker.close()

    def close(self):
        self.done.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=self.options.timeout_seconds + 0.25)
            if self.thread.is_alive():
                self.stop.set()
                channel = self.worker.channel
                if channel is not None:
                    with suppress(OSError):
                        channel.shutdown(socket.SHUT_RDWR)
                self.thread.join(timeout=1)
