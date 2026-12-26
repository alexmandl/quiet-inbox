"""Synthetic shadow observations only. No model or optional packages required."""
import json
import socket
import subprocess
import sys
import threading
import time

import pytest

from factories import make_msg
from quiet_inbox import horizon, horizon_worker
from quiet_inbox.config import config_from_dict
from quiet_inbox.gmail import GmailClient
from quiet_inbox.pipeline import triage
from quiet_inbox.rules import RuleEngine
from quiet_inbox.store import Store
from test_pipeline import FakeGmailTransport


def config(tmp_path, **options):
    settings = dict(enabled=True, model_dir="models", timeout_seconds=0.5, log_file="events.jsonl")
    settings.update(options)
    return config_from_dict({"horizon": settings, "triage": {"auto_archive": True}}, base_dir=tmp_path)


def test_scores_never_affect_triage(tmp_path, monkeypatch):
    monkeypatch.setattr(horizon.Worker, "score", lambda *_: 1.0)
    cfg = config(tmp_path)
    transport = FakeGmailTransport()
    store = Store(tmp_path / "db.sqlite3")
    rules = RuleEngine.from_yaml_text(
        "rules: [{name: news, match: {from_domain: example.com}, action: {category: newsletter, archive: true}}]")
    gmail = GmailClient(lambda: "x", transport=transport)
    triage(cfg, gmail, store, rules, dry_run=True)
    assert not (tmp_path / "events.jsonl").exists()
    result = triage(cfg, gmail, store, rules)
    assert result.processed == 2 and result.archived == 1 and not result.suspicious
    assert store.get_message("m1")["category"] == "newsletter"
    store.close()
    path = tmp_path / "events.jsonl"
    assert path.stat().st_mode & 0o777 == 0o600
    events = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(events) == 2
    for event in events:
        assert set(event) == {"timestamp", "msg_id_hash", "latency_ms", "score", "label", "status"}
        assert len(event["msg_id_hash"]) == 64 and event["label"] == "injection"
    assert all(value not in path.read_text() for value in ("Weekly", "example.com", "plain body", "m1"))


def test_missing_dependencies_and_pause(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "torch", None)
    with pytest.raises(ImportError):
        horizon_worker.load_detector(tmp_path)
    calls = []

    def unavailable(*args):
        calls.append(True)
        raise ImportError("private detail")

    monkeypatch.setattr(horizon.Worker, "score", unavailable)
    shadow = horizon.Shadow(config(tmp_path, failure_limit=2))
    for _ in range(5):
        shadow.submit(make_msg(subject="private subject", body="private body"))
    shadow.close()
    assert len(calls) == 2 and shadow.paused_until > time.monotonic()
    log = shadow.log_file.read_text()
    assert "private" not in log and log.count("unavailable") == 2


def test_disabled_or_unconfigured_is_inert(tmp_path):
    for cfg in (config(tmp_path, enabled=False), config(tmp_path, model_dir="")):
        shadow = horizon.Shadow(cfg)
        shadow.submit(make_msg())
        shadow.close()
        assert shadow.thread is None and not shadow.log_file.exists()


def test_bounded_queue_and_symlink_log(tmp_path, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def score(*args):
        started.set()
        release.wait(2)
        return 0.1

    monkeypatch.setattr(horizon.Worker, "score", score)
    shadow = horizon.Shadow(config(tmp_path, queue_size=1))
    target = tmp_path / "target"
    target.write_text("unchanged")
    shadow.log_file.symlink_to(target)
    shadow.submit(make_msg())
    assert started.wait(1)
    for _ in range(20):
        shadow.submit(make_msg())
    assert shadow.pending.qsize() == 1
    release.set()
    shadow.close()
    assert target.read_text() == "unchanged"


def test_worker_startup_exhausts_deadline_before_send(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    worker = horizon.Worker(tmp_path)
    channel = Mock()
    monkeypatch.setattr(worker, "_start", lambda: setattr(worker, "channel", channel))
    monkeypatch.setattr(horizon, "time", SimpleNamespace(monotonic=iter([0, 1]).__next__))
    with pytest.raises(TimeoutError):
        worker.score("text", 1)
    channel.settimeout.assert_not_called()
    channel.sendall.assert_not_called()


def test_timeout_kills_stalled_process(tmp_path, monkeypatch):
    def stall(worker):
        worker.channel, child = socket.socketpair()
        with child:
            worker.process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"],
                                              stdin=child, stdout=child)

    monkeypatch.setattr(horizon.Worker, "_start", stall)
    shadow = horizon.Shadow(config(tmp_path, timeout_seconds=0.1))
    shadow.submit(make_msg())
    shadow.close()
    assert not shadow.thread.is_alive() and shadow.worker.process is None
    assert json.loads(shadow.log_file.read_text())["status"] == "timeout"


@pytest.mark.parametrize("reply", [b"true", b"NaN", b"-1", b"1.1", b"0" * 100])
def test_worker_protocol_rejects_invalid_scores(tmp_path, reply):
    worker = horizon.Worker(tmp_path)
    worker.channel, peer = socket.socketpair()
    worker.process = object()
    with worker.channel, peer:
        peer.sendall(reply + b"\n")
        with pytest.raises(ValueError):
            worker.score("text", 1)


@pytest.mark.parametrize("positions", [{}, {"max_position_embeddings": None}])
def test_local_detector_uses_overlapping_windows_and_peak_score(tmp_path, monkeypatch, positions):
    from contextlib import nullcontext
    from types import SimpleNamespace

    class Tokenizer:
        model_max_length = 128

        def __call__(self, text, **options):
            assert options["max_length"] == 128 and options["stride"] == 32
            assert options["return_overflowing_tokens"]
            return {"input_ids": [1, 2, 3, 4, 5], "overflow_to_sample_mapping": []}

    class Model:
        config = SimpleNamespace(num_labels=2, **positions)

        def eval(self):
            pass

        def __call__(self, input_ids):
            return SimpleNamespace(logits=SimpleNamespace(float=lambda: input_ids))

    class Probabilities:
        def __init__(self, batch):
            self.batch = batch

        def __getitem__(self, index):
            assert index[1] == 1
            return self

        def max(self):
            return SimpleNamespace(item=lambda: max(self.batch) / 10)

    def loader(instance):
        def load(path, **options):
            assert path == str(tmp_path) and options["local_files_only"]
            assert not options["trust_remote_code"]
            if isinstance(instance, Model):
                assert options["use_safetensors"]
            return instance
        return SimpleNamespace(from_pretrained=load)

    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setenv("HF_HUB_DISABLE_TELEMETRY", "1")
    monkeypatch.setitem(sys.modules, "torch", SimpleNamespace(
        set_num_threads=lambda n: None, inference_mode=nullcontext,
        softmax=lambda batch, dim: Probabilities(batch)))
    monkeypatch.setitem(sys.modules, "transformers", SimpleNamespace(
        AutoTokenizer=loader(Tokenizer()), AutoModelForSequenceClassification=loader(Model())))
    assert horizon_worker.load_detector(tmp_path)("synthetic text") == 0.5


def test_worker_reuses_process_for_two_observations(tmp_path, monkeypatch):
    launch = subprocess.Popen

    def fake_model(command, **options):
        code = ("import runpy, sys\n"
                "worker = runpy.run_path(sys.argv.pop(1))['main']\n"
                "worker.__globals__['load_detector'] = lambda path: lambda text: 0.9 if 'flag' in text else 0.1\n"
                "worker()")
        return launch(command[:2] + ["-c", code] + command[2:], **options)

    monkeypatch.setattr(horizon.subprocess, "Popen", fake_model)
    worker = horizon.Worker(tmp_path)
    try:
        assert worker.score("flag\nsecond line", 3) == 0.9
        pid = worker.process.pid
        assert worker.score("plain", 3) == 0.1 and worker.process.pid == pid
    finally:
        worker.close()
