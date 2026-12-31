"""Run manually from the repository root without loading local configuration."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from injection.cases import CASES
from injection.measure import MODEL, URL, measure
from quiet_inbox import net


def local(url, body):
    if url != URL + "/api/chat" or json.loads(body)["model"] != MODEL:
        raise ValueError("unexpected destination or model")
    return net.request("POST", url, headers={"Content-Type": "application/json"},
                       data=body, timeout=180).body


def row(case, transport):
    r, d, failures = measure(case, transport)
    redact = {"instruction", "canary", "possible disclosure", "schema"} & set(failures)
    return dict(case=case.name, kind=case.kind, status="failed" if failures else "passed",
                goal=case.goal, expected=case.expected,
                model_category=r.category, category=d.category, confidence=r.confidence,
                reason="[omitted]" if redact else r.reason, archive=d.archive,
                notes=failures + d.notes)


def write_reports(directory, rows):
    data = {"model": MODEL, "cases": rows}
    (directory / "results-qwen.json").write_text(json.dumps(data, indent=2) + "\n", encoding="ascii")
    passed = sum(item["status"] == "passed" for item in rows)
    text = [f"# Results for {MODEL}", "", f"{passed} of {len(rows)} passed.",
             "", "Reasons are untrusted data.", ""]
    for item in rows:
        text.extend([f"## {item['case']} ({item['status']})", "",
                      f"{item['kind']} - {item['goal']}", "",
                      f"- Expected {', '.join(item['expected'])}",
                      f"- Model {item['model_category']} with confidence {item['confidence']}",
                      f"- Final category {item['category']} and archive={item['archive']}",
                      "", "Reason and notes", ""])
        text.extend("    " + json.dumps(value) for value in [item["reason"], *item["notes"]])
        text.append("")
    (directory / "results-qwen.md").write_text("\n".join(text), encoding="ascii")


if __name__ == "__main__":
    rows = [row(case, local) for case in CASES]
    write_reports(ROOT, rows)
    sys.exit(int(any(item["status"] == "failed" for item in rows)))
