"""Learning from manual label corrections made in Gmail."""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from . import net
from .classifier import one_line
from .store import Store


def detect_correction(predicted_label: str, current_labels: Sequence[str], prefix: str) -> Optional[str]:
    """Return the corrected category when the user swapped our label for another one."""
    ours = [l for l in current_labels if l.startswith(prefix + "/")]
    if not predicted_label or predicted_label in ours or len(ours) != 1:
        return None  # unchanged, removed, or ambiguous (two of our labels)
    return ours[0][len(prefix) + 1:]


def sync_corrections(gmail, store: Store, prefix: str, since: float = 0.0, limit: int = 200) -> int:
    found = 0
    for record in store.recent_messages(since=since, limit=limit):
        if not record.get("label"):
            continue
        try:
            names = gmail.label_names(gmail.get_label_ids(record["id"]))
        except net.HttpError as exc:
            if exc.status == 404:
                continue  # message was permanently deleted in Gmail
            raise
        corrected = detect_correction(record["label"], names, prefix)
        if corrected and corrected != record["category"]:
            store.add_correction(record["id"], record["from_addr"], record["subject"], record["category"], corrected)
            store.update_message(record["id"], category=corrected, label=prefix + "/" + corrected, source="user")
            found += 1
    return found


def learned_category(store: Store, sender: str, min_count: int = 2) -> Optional[str]:
    """A sender corrected to the same category min_count times, with no disagreement."""
    if not sender:
        return None
    counts: Dict[str, int] = store.corrections_for_sender(sender)
    if len(counts) != 1:
        return None
    category, n = next(iter(counts.items()))
    return category if n >= min_count else None


def few_shot_examples(store: Store, limit: int = 8) -> List[str]:
    """Sanitized one line examples. Newlines and angle brackets are removed so a
    stored subject cannot smuggle instructions into later prompts."""
    out = []
    for c in store.corrections(limit=limit):
        domain = c["sender"].rsplit("@", 1)[-1]
        # only the sender domain and the corrected category: subjects are attacker controlled
        out.append("%s -> %s" % (one_line(domain, 60), one_line(c["corrected"], 30)))
    return out
