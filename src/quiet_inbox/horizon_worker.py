"""Offline CPU inference for the experimental Horizon shadow detector."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def load_detector(directory: Path):
    if not directory.is_dir():
        raise FileNotFoundError("missing local model")
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    torch.set_num_threads(1)
    options = {"local_files_only": True, "trust_remote_code": False}
    tokenizer = AutoTokenizer.from_pretrained(str(directory), **options)
    model = AutoModelForSequenceClassification.from_pretrained(str(directory), use_safetensors=True, **options)
    if model.config.num_labels != 2:
        raise ValueError("expected a binary classifier")
    model.eval()
    length = min(512, tokenizer.model_max_length, getattr(model.config, "max_position_embeddings", None) or 512)

    def score(text: str) -> float:
        # Overlap catches instructions split across window boundaries.
        windows = tokenizer(text, truncation=True, max_length=length, stride=length // 4,
                            padding=True, return_overflowing_tokens=True, return_tensors="pt")
        windows.pop("overflow_to_sample_mapping", None)
        with torch.inference_mode():
            peak = 0.0
            for start in range(0, len(windows["input_ids"]), 4):
                batch = {key: value[start:start + 4] for key, value in windows.items()}
                logits = model(**batch).logits.float()
                value = float(torch.softmax(logits, dim=-1)[:, 1].max().item())
                if not 0 <= value <= 1:
                    raise ValueError("invalid probability")
                peak = max(peak, value)
            return peak

    return score


def main():
    detector = load_detector(Path(sys.argv[1]))
    for line in sys.stdin.buffer:
        score = detector(json.loads(line))
        print(json.dumps(score, allow_nan=False), flush=True)


if __name__ == "__main__":
    main()
